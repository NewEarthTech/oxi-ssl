//! `oxi-ssl`: an `openssl(1)`-compatible command-line tool.
//!
//! Flag-level parity target: docs/PARITY.md.

#![forbid(unsafe_code)]

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use oxi_ssl_cli::{Io, Stdin, commands};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    // The arguments can hold secrets (`-pkeyopt hexseed:`, `-hmac`), so they
    // are wiped when the command ends. On Unix they are the bytes given, as
    // the oracle reads them; Windows hands over UTF-16, which must be valid
    // to name a file there.
    let mut args: Zeroizing<Vec<Vec<u8>>> = Zeroizing::new(Vec::new());
    for arg in std::env::args_os().skip(1) {
        #[cfg(not(unix))]
        if arg.to_str().is_none() {
            eprintln!("oxi-ssl: argument is not valid UTF-8: {}", arg.display());
            return ExitCode::FAILURE;
        }
        args.push(arg.into_encoded_bytes());
    }
    let terminal = std::io::stdin().is_terminal();
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let code = commands::dispatch(
        &args,
        &mut Io {
            stdin: if terminal {
                Stdin::terminal(&mut stdin)
            } else {
                Stdin::new(&mut stdin)
            },
            stdout: &mut stdout,
            stderr: &mut stderr,
        },
    );
    // A closed stdout (for example `| head`) must not turn into a panic.
    let flushed = stdout.flush().is_ok();
    ExitCode::from(if flushed { code } else { 1 })
}
