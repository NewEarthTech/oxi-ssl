//! The random-state options `-rand` and `-writerand`, which `dgst`, `rand`,
//! `genpkey`, `pkeyutl` and others share (openssl(1), "Random State
//! Options").
//!
//! oxi-ssl reads the operating system's generator for every request (ADR
//! 0007), so there is no pool for `-rand` to seed: it checks that each file
//! opens, as the oracle does, and reads nothing into the output.
//! `-writerand` writes 1,024 fresh random bytes, readable by the owner only,
//! when the command ends, even when it fails, as the oracle does.

use std::io::Write;

use oxi_ssl::rand::{Rng, SystemRng};

use crate::Io;
use crate::opts::{self, Entry, Value};

/// The `-rand` option.
pub const RAND: Entry = Entry::opt(
    "rand",
    Value::Str,
    "Load the given file(s) into the random number generator",
);

/// The `-writerand` option.
pub const WRITERAND: Entry = Entry::opt(
    "writerand",
    Value::OutFile,
    "Write random data to the specified file",
);

/// How many bytes `-writerand` writes.
const SEED_FILE_LEN: usize = 1024;

/// What the random-state options asked for so far.
#[derive(Debug, Default)]
pub struct RandomState {
    load: Vec<Vec<u8>>,
    write: Option<Vec<u8>>,
}

impl RandomState {
    /// Records `-rand` or `-writerand` with its value. Returns false for any
    /// other option.
    pub fn take(&mut self, opt: &str, value: Option<&[u8]>) -> bool {
        match (opt, value) {
            ("rand", Some(files)) => self.load.push(files.to_vec()),
            ("writerand", Some(file)) => self.write = Some(file.to_vec()),
            _ => return false,
        }
        true
    }

    /// Opens every `-rand` file, in order. The files of one `-rand` are
    /// separated as `PATH` entries are.
    ///
    /// # Errors
    ///
    /// The exit code 1 when any file does not open, after saying so on
    /// stderr for each one, as the oracle does.
    pub fn load(&self, io: &mut Io<'_>) -> Result<(), u8> {
        self.load_into(true, io)
    }

    /// As [`RandomState::load`], with or without a `generator` to load
    /// into: the oracle has none without its default provider, and then
    /// fails at every file, whether or not it opens.
    ///
    /// # Errors
    ///
    /// As [`RandomState::load`].
    pub fn load_into(&self, generator: bool, io: &mut Io<'_>) -> Result<(), u8> {
        let mut loaded = true;
        for files in &self.load {
            for file in std::env::split_paths(&opts::os_str(files)) {
                if !generator || std::fs::File::open(&file).is_err() {
                    say!(
                        io.stderr,
                        "Can't load ",
                        file.as_os_str().as_encoded_bytes(),
                        " into RNG"
                    );
                    loaded = false;
                }
            }
        }
        if loaded { Ok(()) } else { Err(1) }
    }

    /// Writes the `-writerand` file, if one was asked for, and returns the
    /// command's exit code: `code`, or 1 when the file cannot be written.
    pub fn finish(&self, code: u8, io: &mut Io<'_>) -> u8 {
        self.finish_from(true, code, io)
    }

    /// As [`RandomState::finish`], with or without a `generator` to draw
    /// the bytes from: without one, as in the oracle without its default
    /// provider, no file is written and the command fails.
    pub fn finish_from(&self, generator: bool, code: u8, io: &mut Io<'_>) -> u8 {
        let Some(path) = &self.write else {
            return code;
        };
        let mut seed = [0u8; SEED_FILE_LEN];
        let written = generator
            && SystemRng.fill_bytes(&mut seed).is_ok()
            && owner_only(path)
                .and_then(|mut file| file.write_all(&seed))
                .is_ok();
        if written {
            code
        } else {
            let _ = writeln!(io.stderr, "Cannot write random bytes:");
            1
        }
    }
}

/// Creates or truncates `path`, readable and writable by its owner only.
fn owner_only(path: &[u8]) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(opts::path(path))
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    /// Every `-rand` file that does not open is named, as the oracle names
    /// each, and the command fails after the last.
    #[test]
    fn every_file_that_does_not_load_is_named() {
        let (code, out, err) = run(
            &[
                "rand",
                "-rand",
                "missing-a.bin",
                "-rand",
                "missing-b.bin",
                "-hex",
                "1",
            ],
            b"",
        );
        assert_eq!(code, 1);
        assert_eq!(out, "");
        assert_eq!(
            err,
            "Can't load missing-a.bin into RNG\nCan't load missing-b.bin into RNG\n"
        );
    }
}
