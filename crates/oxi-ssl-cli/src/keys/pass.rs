//! Passphrases: the sources `-passin`, `-passout`, and `genpkey -pass` name
//! (openssl-passphrase-options(1)), and the prompt the oracle falls back to
//! when a key needs a passphrase and none was named.
//!
//! A passphrase is read into a buffer wiped on drop and is never copied
//! into a `String`. A file, a descriptor, and stdin give their first line
//! as C's `fgets` reads it into the oracle's 1,024-byte buffer: at most
//! 1,023 bytes, ending after a newline, which is dropped, as is anything
//! from a NUL on. When `-passin` and `-passout` name the same file,
//! descriptor, or stdin, the input passphrase is its first line and the
//! output passphrase the next. `stdin` takes one line and leaves the rest
//! of stdin for the command; `fd:` reads ahead, as the oracle's buffered
//! reader does, and the rest of what it read is dropped.
//!
//! An `env:` passphrase is the variable's value, which stays in the
//! process environment, where oxi-ssl cannot wipe it. A `pass:` passphrase
//! is an argument, which `main` wipes when the command ends.

use std::fs::File;

use zeroize::Zeroizing;

use super::file::Reported;
use crate::Io;
use crate::opts::{self, ParseError};
use crate::stream::Held;

/// A passphrase, wiped on drop.
pub type Passphrase = Zeroizing<Vec<u8>>;

/// The longest line a file, descriptor, or stdin gives.
const LINE_MAX: usize = 1023;

/// The longest answer to a prompt; a longer one is refused.
const PROMPT_MAX: usize = 1024;

const READ_FAILED: &str = "Error reading password from BIO";

/// The line `genpkey`, `pkeyutl`, and `dgst` close a passphrase failure
/// with.
pub const PASSWORD_FAILURE: &str = "Error getting password";

/// The line `pkey` closes a passphrase failure with.
pub const PASSWORDS_FAILURE: &str = "Error getting passwords";

/// Where a passphrase comes from, as an argument names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// `pass:PASSWORD`.
    Pass(&'a [u8]),
    /// `env:VAR`.
    Env(&'a [u8]),
    /// `file:PATH`.
    File(&'a [u8]),
    /// `fd:NUMBER`, the number as typed.
    Fd(&'a [u8]),
    /// `stdin`.
    Stdin,
}

impl<'a> Source<'a> {
    /// The source `arg` names: `stdin` exactly, or one of the four
    /// prefixes, spelled exactly, with its colon among the first five
    /// bytes.
    ///
    /// # Errors
    ///
    /// The oracle's line for an argument that names no source.
    pub fn parse(arg: &'a [u8]) -> Result<Self, Vec<u8>> {
        if arg == b"stdin" {
            return Ok(Self::Stdin);
        }
        let Some(colon) = arg.iter().take(5).position(|&byte| byte == b':') else {
            return Err(
                b"Invalid password argument, missing ':' within the first 5 chars".to_vec(),
            );
        };
        let (prefix, rest) = arg.split_at(colon + 1);
        match prefix {
            b"pass:" => Ok(Self::Pass(rest)),
            b"env:" => Ok(Self::Env(rest)),
            b"file:" => Ok(Self::File(rest)),
            b"fd:" => Ok(Self::Fd(rest)),
            _ => Err([
                &b"Invalid password argument, starting with \""[..],
                prefix,
                b"\"",
            ]
            .concat()),
        }
    }
}

/// The passphrases a command's options gave.
#[derive(Default)]
pub struct Passphrases {
    /// From `-passin`.
    pub input: Option<Passphrase>,
    /// From `-passout` or `genpkey -pass`.
    pub output: Option<Passphrase>,
}

/// A stream a file or descriptor source was opened as, kept so that the
/// second passphrase of the same source is its next line.
enum Opened {
    Stream(Held<File>),
    /// Descriptor 0, which is stdin, read ahead as the oracle reads it.
    Stdin,
}

/// Reads the passphrases `passin` and `passout` name, in that order, as
/// the oracle does before it reads or writes a key. `failure` is the line
/// the oracle closes a failure with, `Error getting passwords` for `pkey`
/// and `Error getting password` for the others; `command` prefixes the
/// line for a descriptor number that does not parse.
///
/// # Errors
///
/// [`Reported`] after the reason and `failure`.
pub fn fetch(
    command: &str,
    passin: Option<&[u8]>,
    passout: Option<&[u8]>,
    failure: &str,
    io: &mut Io<'_>,
) -> Result<Passphrases, Reported> {
    let mut opened = None;
    let mut read_ahead = false;
    let mut get = |arg: Option<&[u8]>, shared: bool, io: &mut Io<'_>| match arg {
        None => Ok(None),
        Some(arg) => {
            if !shared {
                // A descriptor read drops what it read ahead when it is
                // done with, so another reader of descriptor 0 finds none.
                if matches!(opened, Some(Opened::Stdin)) {
                    io.stdin.discard();
                }
                opened = None;
            }
            let source = Source::parse(arg).map_err(|line| vec![line])?;
            let read = read(source, &mut opened, command, io);
            read_ahead |= matches!(opened, Some(Opened::Stdin));
            read.map(Some)
        }
    };
    let input = get(passin, false, io);
    let output = match &input {
        Ok(_) => get(passout, passin.is_some() && passin == passout, io),
        Err(_) => Ok(None),
    };
    if read_ahead {
        io.stdin.discard();
    }
    match input.and_then(|input| output.map(|output| (input, output))) {
        Ok((input, output)) => Ok(Passphrases { input, output }),
        Err(lines) => {
            for line in lines {
                say!(io.stderr, line);
            }
            say!(io.stderr, failure);
            Err(Reported)
        }
    }
}

/// The passphrase `source` gives, reading on from `opened` when it is the
/// stream the same source was opened as. `Err` holds the lines that say
/// why there is none.
fn read(
    source: Source<'_>,
    opened: &mut Option<Opened>,
    command: &str,
    io: &mut Io<'_>,
) -> Result<Passphrase, Vec<Vec<u8>>> {
    let failed = || vec![READ_FAILED.as_bytes().to_vec()];
    let line = match source {
        Source::Pass(text) => return Ok(Zeroizing::new(text.to_vec())),
        Source::Env(name) => {
            return match std::env::var_os(opts::os_str(name)) {
                Some(value) => Ok(Zeroizing::new(value.into_encoded_bytes())),
                None => Err(vec![[b"No environment variable ", name].concat()]),
            };
        }
        Source::Stdin => io.stdin.read_line(LINE_MAX),
        Source::File(path) => {
            if opened.is_none() {
                let file = File::open(opts::path(path))
                    .map_err(|_| vec![[b"Can't open file ", path].concat()])?;
                *opened = Some(Opened::Stream(Held::new(file)));
            }
            next_line(opened, io)
        }
        Source::Fd(number) => {
            if opened.is_none() {
                *opened = Some(open_descriptor(number, command)?);
            }
            next_line(opened, io)
        }
    };
    match line {
        Ok(Some(line)) => Ok(c_string(&line)),
        Ok(None) | Err(_) => Err(failed()),
    }
}

/// The next line of the stream a file or descriptor source was opened as.
fn next_line(
    opened: &mut Option<Opened>,
    io: &mut Io<'_>,
) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    match opened {
        Some(Opened::Stream(stream)) => stream.read_line(LINE_MAX),
        Some(Opened::Stdin) => io.stdin.read_line(LINE_MAX),
        None => Ok(None),
    }
}

/// The descriptor `number` names, read as the oracle reads an integer
/// option. Descriptor 0 is stdin. Another is opened through `/dev/fd`,
/// which on Linux opens the file anew, at its start, where the oracle
/// reads on from the descriptor's offset; a descriptor that does not open
/// gives no line, as one the oracle cannot read.
fn open_descriptor(number: &[u8], command: &str) -> Result<Opened, Vec<Vec<u8>>> {
    let inaccessible = || [b"Can't access file descriptor ", number].concat();
    let fd = match opts::integer(number) {
        Ok(fd) => i32::try_from(fd).map_err(|_| ParseError::OutOfRange(number.to_vec())),
        Err(error) => Err(error),
    };
    let fd = match fd {
        Ok(fd) => fd,
        Err(error) => {
            let mut lines: Vec<Vec<u8>> = error
                .lines()
                .into_iter()
                .map(|line| [command.as_bytes(), b": ", &line].concat())
                .collect();
            lines.push(inaccessible());
            return Err(lines);
        }
    };
    if fd < 0 {
        return Err(vec![inaccessible()]);
    }
    if fd == 0 {
        return Ok(Opened::Stdin);
    }
    File::open(format!("/dev/fd/{fd}"))
        .map(|file| Opened::Stream(Held::new(file)))
        .map_err(|_| vec![READ_FAILED.as_bytes().to_vec()])
}

/// A line as the passphrase C reads from it: up to its first newline or
/// NUL.
fn c_string(line: &[u8]) -> Passphrase {
    let end = line
        .iter()
        .position(|&byte| byte == b'\n' || byte == 0)
        .unwrap_or(line.len());
    let mut passphrase = Zeroizing::new(Vec::with_capacity(end));
    passphrase.extend_from_slice(line.get(..end).unwrap_or_default());
    passphrase
}

/// Asks for the passphrase of the key file `name`, as the oracle does when
/// it meets an encrypted key and no `-passin` was given: the prompt on
/// stderr, then one line of stdin, which must end in a newline. On a
/// terminal, echo is off while the line is typed.
pub fn prompt_input(name: &[u8], io: &mut Io<'_>) -> Option<Passphrase> {
    let prompt = [&b"Enter pass phrase for "[..], name, b":"].concat();
    ask(&prompt, PROMPT_MAX, io)
}

/// Asks for the passphrase to encrypt a key with, twice, as the oracle
/// does when a cipher was named and no `-passout` or `-pass`. `None` when
/// either answer is missing or they differ, which the oracle reports with
/// `Verify failure`.
pub fn prompt_output(io: &mut Io<'_>) -> Option<Passphrase> {
    prompt_verified(b"Enter pass phrase:", true, PROMPT_MAX, io)
}

/// Asks with `prompt` for a passphrase of at most `max` bytes, and when
/// `verify`, asks again with `Verifying - ` before the prompt. `None` when
/// an answer is missing or too long, or the two differ, which prints
/// `Verify failure`.
pub fn prompt_verified(
    prompt: &[u8],
    verify: bool,
    max: usize,
    io: &mut Io<'_>,
) -> Option<Passphrase> {
    let first = ask(prompt, max, io)?;
    if !verify {
        return Some(first);
    }
    let again = [&b"Verifying - "[..], prompt].concat();
    let second = ask(&again, max, io)?;
    if first.as_slice() != second.as_slice() {
        say!(io.stderr, "Verify failure");
        return None;
    }
    Some(first)
}

/// Writes `prompt` to stderr, reads the answer from stdin, at most `max`
/// bytes and a newline, and ends the prompt's line. A terminal's echo is
/// turned off around the read, with `stty`; if it cannot be, nothing is
/// read.
fn ask(prompt: &[u8], max: usize, io: &mut Io<'_>) -> Option<Passphrase> {
    let _ = io.stderr.write_all(prompt);
    let _ = io.stderr.flush();
    let terminal = io.stdin.is_terminal();
    let line = if terminal && !set_echo(false) {
        None
    } else {
        let line = io.stdin.read_line(max + 1);
        if terminal {
            set_echo(true);
        }
        line.ok().flatten()
    };
    say!(io.stderr, "");
    let line = line?;
    match line.split_last() {
        Some((b'\n', _)) => Some(c_string(&line)),
        _ => None,
    }
}

/// Turns the terminal's echo on or off with `stty`, which works on the
/// terminal it inherits as stdin. Whether it worked.
fn set_echo(on: bool) -> bool {
    std::process::Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
mod tests {
    use super::{Source, c_string, fetch};
    use crate::commands::testing::with_io;

    #[test]
    fn sources_follow_the_oracles_spelling() {
        assert_eq!(Source::parse(b"pass:a:b"), Ok(Source::Pass(b"a:b")));
        assert_eq!(Source::parse(b"env:X"), Ok(Source::Env(b"X")));
        assert_eq!(Source::parse(b"file:"), Ok(Source::File(b"")));
        assert_eq!(Source::parse(b"fd:3"), Ok(Source::Fd(b"3")));
        assert_eq!(Source::parse(b"stdin"), Ok(Source::Stdin));
        let error = |arg: &[u8]| {
            Source::parse(arg)
                .err()
                .map(|line| String::from_utf8_lossy(&line).into_owned())
        };
        let missing = "Invalid password argument, missing ':' within the first 5 chars";
        for arg in [&b"stdin:"[..], b"stdin ", b"abcde:x", b"secret", b""] {
            assert_eq!(error(arg).as_deref(), Some(missing), "{arg:?}");
        }
        assert_eq!(
            error(b"PASS:x").as_deref(),
            Some("Invalid password argument, starting with \"PASS:\"")
        );
        assert_eq!(
            error(b":x").as_deref(),
            Some("Invalid password argument, starting with \":\"")
        );
    }

    #[test]
    fn a_line_ends_at_a_newline_or_a_nul() {
        assert_eq!(c_string(b"sec\0ret\n").as_slice(), b"sec");
        assert_eq!(c_string(b"secret\r\n").as_slice(), b"secret\r");
        assert_eq!(c_string(b"\n").as_slice(), b"");
    }

    #[test]
    fn the_same_stdin_gives_two_lines_and_leaves_the_rest() {
        let (got, rest) = with_io(b"in\nout\nDATA", |io| {
            fetch("pkey", Some(b"stdin"), Some(b"stdin"), "Error", io)
                .ok()
                .map(|p| (p.input.map(|p| p.to_vec()), p.output.map(|p| p.to_vec())))
        });
        assert_eq!(got, Some((Some(b"in".to_vec()), Some(b"out".to_vec()))));
        assert_eq!(rest, b"DATA");
    }

    #[test]
    fn descriptor_zero_reads_ahead() {
        let (got, rest) = with_io(b"in\nDATA", |io| {
            fetch("pkey", Some(b"fd:0"), None, "Error", io)
                .ok()
                .and_then(|p| p.input.map(|p| p.to_vec()))
        });
        assert_eq!((got, rest), (Some(b"in".to_vec()), Vec::new()));
    }
}
