//! The random-state options `-rand` and `-writerand`, which `dgst`, `rand`,
//! `genpkey`, `pkeyutl` and others share (openssl(1), "Random State
//! Options").
//!
//! oxi-ssl reads the operating system's generator for every request (ADR
//! 0007), so there is no pool for `-rand` to seed: it checks that each file
//! opens, as the oracle does, and reads nothing into the output.
//! `-writerand` writes 1,024 fresh random bytes, readable by the owner only,
//! when the command ends, even when it fails, as the oracle does. Like the
//! oracle, it writes only a regular file or a new one, never a device.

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
            && regular_or_new(path)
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

/// Whether `path` is a regular file or names nothing yet.
fn regular_or_new(path: &[u8]) -> bool {
    std::fs::metadata(opts::path(path)).map_or(true, |meta| meta.is_file())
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
    use std::path::PathBuf;

    use crate::commands::STANDARD;
    use crate::commands::testing::run;
    use crate::opts::Entry;

    /// The commands 4.1.1 gives `-rand` and `-writerand` (each one's
    /// `-help`) that oxi-ssl has. 4.1.1's others are `ca`, `cmp`,
    /// `dsaparam`, `gendsa`, `rsautl`, `speed`, `srp` and `ts`.
    const ORACLE_LISTS: &[&str] = &[
        "cms", "dgst", "dhparam", "ecparam", "enc", "genpkey", "genrsa", "passwd", "pkcs12",
        "pkcs8", "pkeyutl", "rand", "req", "s_client", "s_server", "smime", "x509",
    ];

    /// The commands whose option table lists `-<option>`.
    fn listing(option: &str) -> Vec<&'static str> {
        STANDARD
            .iter()
            .filter(|command| {
                command
                    .spec
                    .entries
                    .iter()
                    .any(|entry| matches!(entry, Entry::Opt(opt) if opt.name == option))
            })
            .map(|command| command.name)
            .collect()
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("oxi-ssl-random-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        dir
    }

    fn text(path: &std::path::Path) -> &str {
        path.to_str()
            .unwrap_or_else(|| panic!("{} is not UTF-8", path.display()))
    }

    /// Every command that lists `-rand` refuses a file that does not open
    /// before anything else, as 4.1.1 does; smime exits 0 there, as it does
    /// on a usage error.
    #[test]
    fn every_command_refuses_a_rand_file_that_does_not_open() {
        assert_eq!(listing("rand"), ORACLE_LISTS);
        let dir = scratch("rand");
        let missing = dir.join("missing.bin");
        for &name in ORACLE_LISTS {
            let (code, out, err) = run(&[name, "-rand", text(&missing)], b"");
            let expected = u8::from(name != "smime");
            assert_eq!(
                (code, out.as_str(), err),
                (
                    expected,
                    "",
                    format!("Can't load {} into RNG\n", text(&missing))
                ),
                "{name}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every command that lists `-writerand` writes 1,024 bytes there,
    /// readable by the owner only, even when it ends on a usage error, as
    /// 4.1.1 does.
    #[test]
    fn every_command_writes_its_writerand_file_however_it_ends() {
        assert_eq!(listing("writerand"), ORACLE_LISTS);
        let dir = scratch("writerand");
        for &name in ORACLE_LISTS {
            let path = dir.join(format!("{name}.bin"));
            let (_, _, err) = run(&[name, "-writerand", text(&path), "-no-such-option"], b"");
            assert!(!err.contains("Cannot write random bytes"), "{name}: {err}");
            let meta = std::fs::metadata(&path).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(meta.len(), 1024, "{name}");
            #[cfg(unix)]
            assert_eq!(
                std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777,
                0o600,
                "{name}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A path that names something other than a regular file is refused, as
    /// 4.1.1 refuses one, whether it is a folder or a device.
    #[test]
    fn writerand_refuses_what_is_not_a_regular_file() {
        let dir = scratch("device");
        let mut targets = vec![dir.clone()];
        if cfg!(unix) {
            targets.push(PathBuf::from("/dev/null"));
        }
        for target in targets {
            let (code, out, err) = run(&["rand", "-writerand", text(&target), "-hex", "1"], b"");
            assert_eq!(code, 1, "{}", target.display());
            assert_eq!(out.len(), 3, "{}", target.display());
            assert_eq!(err, "Cannot write random bytes:\n", "{}", target.display());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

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
