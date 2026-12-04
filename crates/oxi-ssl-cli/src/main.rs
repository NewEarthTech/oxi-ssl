//! `oxi-ssl`: an `openssl(1)`-compatible command-line tool.
//!
//! Flag-level parity target: docs/PARITY.md.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("version") => {
            println!("oxi-ssl {}", oxi_ssl::VERSION);
            ExitCode::SUCCESS
        }
        Some(command) => {
            eprintln!("Invalid command '{command}'; type \"help\" for a list.");
            ExitCode::FAILURE
        }
        None => {
            eprintln!("oxi-ssl: no command given");
            ExitCode::FAILURE
        }
    }
}
