//! The library behind the `oxi-ssl` binary: option tables and commands.
//!
//! Commands take an [`Io`] instead of the process streams, so tests run them
//! in process. Their arguments are the bytes the command line gave, which
//! need not be UTF-8.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Writes one line to a stream: each piece, text or bytes, as given, then a
/// newline, ignoring a write error as the oracle does for its messages.
/// A message quotes arguments as the bytes given, so it is built from bytes
/// rather than formatted text.
macro_rules! say {
    ($out:expr, $($part:expr),* $(,)?) => {{
        let mut line: Vec<u8> = Vec::new();
        $(line.extend_from_slice(AsRef::<[u8]>::as_ref(&$part));)*
        line.push(b'\n');
        let _ = std::io::Write::write_all(&mut *$out, &line);
    }};
}

pub mod certtext;
pub mod commands;
pub mod config;
pub mod dn;
pub mod http;
pub mod keys;
pub mod mime;
pub mod net;
pub mod opts;
pub mod stream;
#[cfg(test)]
mod timing;
pub mod verification;
pub mod x509v3;

use std::io::Write;

pub use stream::Stdin;

/// The streams a command reads and writes.
pub struct Io<'a> {
    /// Standard input, after whatever a passphrase read took past its line.
    pub stdin: Stdin<'a>,
    /// Standard output.
    pub stdout: &'a mut dyn Write,
    /// Standard error.
    pub stderr: &'a mut dyn Write,
}
