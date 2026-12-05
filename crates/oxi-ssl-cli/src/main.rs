//! `oxi-ssl`: an `openssl(1)`-compatible command-line tool.
//!
//! Flag-level parity target: docs/PARITY.md.

#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

use oxi_ssl_cli::{Io, commands};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    // The arguments can hold secrets (`-pkeyopt hexseed:`, `-hmac`), so they
    // are wiped when the command ends.
    let args: Zeroizing<Vec<String>> = match std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect()
    {
        Ok(args) => Zeroizing::new(args),
        Err(arg) => {
            eprintln!("oxi-ssl: argument is not valid UTF-8: {}", arg.display());
            return ExitCode::FAILURE;
        }
    };
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let code = commands::dispatch(
        &args,
        &mut Io {
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
    );
    // A closed stdout (for example `| head`) must not turn into a panic.
    let flushed = stdout.flush().is_ok();
    ExitCode::from(if flushed { code } else { 1 })
}
