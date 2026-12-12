//! The child process of the residue test, `tests/residue.rs`.
//!
//! `residue-child CASE` reads the case's input from stdin, runs the case,
//! drops everything it made, prints each reported secret as `secret NAME
//! HEX` and then `ready`, and blocks reading stdin. The parent reads its
//! memory meanwhile, then closes stdin, and the child exits.

#![forbid(unsafe_code)]

use std::fs::File;
use std::hint::black_box;
use std::io::{Read, Write};
use std::process::ExitCode;

use oxi_ssl_conformance::residue::{self, Outcome};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let Some(case) = std::env::args()
        .nth(1)
        .and_then(|name| residue::find(&name))
    else {
        eprintln!(
            "usage: residue-child CASE, with CASE one of oxi_ssl_conformance::residue::CASES"
        );
        return ExitCode::FAILURE;
    };
    // std's stdin keeps what it reads in a buffer it never wipes, so the
    // input is read unbuffered, straight into a buffer wiped on drop.
    let mut stdin = File::open("/dev/stdin").expect("stdin opens");
    let mut input = Zeroizing::new(vec![0u8; case.input_len]);
    stdin.read_exact(&mut input).expect("the input arrives");
    let mut outcome = Outcome::default();
    residue::run_beneath(case, &input, &mut outcome);
    drop(input);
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
