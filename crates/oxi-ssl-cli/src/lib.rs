//! The library behind the `oxi-ssl` binary: option tables and commands.
//!
//! Commands take an [`Io`] instead of the process streams, so tests run them
//! in process.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod commands;
pub mod keys;
pub mod opts;

use std::io::{Read, Write};

/// The streams a command reads and writes.
pub struct Io<'a> {
    /// Standard input.
    pub stdin: &'a mut dyn Read,
    /// Standard output.
    pub stdout: &'a mut dyn Write,
    /// Standard error.
    pub stderr: &'a mut dyn Write,
}
