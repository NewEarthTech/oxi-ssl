//! Passphrases: the sources `-passin`, `-passout`, and `genpkey -pass` name
//! (openssl-passphrase-options(1)), and the prompt the oracle falls back to
//! when a key needs a passphrase and none was named.
//!
//! A passphrase is read into a buffer wiped on drop and is never copied
//! into a `String`. A file, a descriptor, and stdin give their first line
//! as C's `fgets` reads it into the oracle's 1,024-byte buffer: at most
//! 1,023 bytes, ending after a newline, which is dropped, as is anything
//! from a NUL on. A file and `stdin` count what `fgets` read as the
//! length of that C string, so a line that starts with a NUL reads as no
//! line at all; a descriptor counts the bytes it read, so only its end
//! gives no line. When `-passin` and `-passout` name the same file,
//! descriptor, or stdin, the input passphrase is its first line and the
//! output passphrase the next. `stdin` takes one line and leaves the rest
//! of stdin for the command; `fd:` reads ahead, as the oracle's buffered
//! reader does, and the rest of what it read is dropped, so another
//! spelling of the same descriptor reads on after it.
//!
//! An `env:` passphrase is the variable's value, which stays in the
//! process environment, where oxi-ssl cannot wipe it. A `pass:` passphrase
//! is an argument, which `main` wipes when the command ends.

use std::fs::File;
use std::io::Read;
use std::process::{Child, Command, Stdio};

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

/// The bytes Ctrl-C and Ctrl-Z type on a terminal whose signals are off,
/// which cancel a prompt.
const CANCEL: &[u8] = b"\x03\x1a";

/// The most bytes the oracle reads at a time when it reads on after an
/// answer that shows no newline: what C's `fgets` reads into 4 bytes.
const READ_ON: usize = 3;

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
    /// A file, or, with its number, a descriptor other than 0, opened anew
    /// where it stands.
    File(Held<File>, Option<i32>),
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
            let source = Source::parse(arg).map_err(|line| vec![line])?;
            if !shared {
                // A descriptor read drops what it read ahead when it is
                // done with, so another reader of the same descriptor reads
                // on after it, and one of descriptor 0 finds nothing.
                opened = match opened.take() {
                    Some(Opened::Stdin) => {
                        io.stdin.discard();
                        None
                    }
                    Some(Opened::File(mut held, Some(fd)))
                        if source.descriptor(command).ok() == Some(fd) =>
                    {
                        held.discard();
                        Some(Opened::File(held, Some(fd)))
                    }
                    _ => None,
                };
            }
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
    let counts_c_string = matches!(source, Source::Stdin | Source::File(_));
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
                *opened = Some(Opened::File(Held::new(file), None));
            }
            next_line(opened, io)
        }
        Source::Fd(number) => {
            if opened.is_none() {
                *opened = Some(match source.descriptor(command)? {
                    0 => Opened::Stdin,
                    fd => open_descriptor(fd, number)?,
                });
            }
            next_line(opened, io)
        }
    };
    match line {
        Ok(Some(line)) if !(counts_c_string && line.first() == Some(&0)) => Ok(c_string(&line)),
        Ok(_) | Err(_) => Err(failed()),
    }
}

/// The next line of the stream a file or descriptor source was opened as.
fn next_line(
    opened: &mut Option<Opened>,
    io: &mut Io<'_>,
) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    match opened {
        Some(Opened::File(stream, _)) => stream.read_line(LINE_MAX),
        Some(Opened::Stdin) => io.stdin.read_line(LINE_MAX),
        None => Ok(None),
    }
}

impl Source<'_> {
    /// The descriptor an `fd:` source names, read as the oracle reads an
    /// integer option; `Err` holds the oracle's lines for a number that
    /// does not parse or is negative, with `command` before the first.
    fn descriptor(&self, command: &str) -> Result<i32, Vec<Vec<u8>>> {
        let Self::Fd(number) = *self else {
            return Err(Vec::new());
        };
        let fd = match opts::integer(number) {
            Ok(fd) => i32::try_from(fd).map_err(|_| ParseError::OutOfRange(number.to_vec())),
            Err(error) => Err(error),
        };
        match fd {
            Ok(fd) if fd >= 0 => Ok(fd),
            Ok(_) => Err(vec![inaccessible(number)]),
            Err(error) => {
                let mut lines: Vec<Vec<u8>> = error
                    .lines()
                    .into_iter()
                    .map(|line| [command.as_bytes(), b": ", &line].concat())
                    .collect();
                lines.push(inaccessible(number));
                Err(lines)
            }
        }
    }
}

/// The line for a descriptor the oracle cannot read, `number` as typed.
fn inaccessible(number: &[u8]) -> Vec<u8> {
    [b"Can't access file descriptor ", number].concat()
}

/// Descriptor `fd`, not 0, to read passphrases from. It is opened anew
/// through `/dev/fd`, since std has no safe way to read a raw descriptor.
/// On Linux that opens the file or pipe behind it for reading whatever the
/// descriptor's own mode, so a descriptor open for writing only is refused
/// first, as the oracle cannot read it, and a regular file opens at its
/// start, so the new file is moved to where the descriptor stands. Both
/// come from `/proc/self/fdinfo`. A socket does not open there, and a
/// descriptor that does not open gives no line, as one the oracle cannot
/// read. `number` is the descriptor as typed, which only the refusal
/// outside Unix quotes.
#[cfg(unix)]
fn open_descriptor(fd: i32, _: &[u8]) -> Result<Opened, Vec<Vec<u8>>> {
    let failed = || vec![READ_FAILED.as_bytes().to_vec()];
    #[cfg(target_os = "linux")]
    let info = DescriptorInfo::of(fd);
    #[cfg(target_os = "linux")]
    if info.write_only {
        return Err(failed());
    }
    let file = File::open(format!("/dev/fd/{fd}")).map_err(|_| failed())?;
    #[cfg(target_os = "linux")]
    let file = info.position(file).map_err(|_| failed())?;
    Ok(Opened::File(Held::new(file), Some(fd)))
}

/// Outside Unix the oracle reads no descriptor but 0.
#[cfg(not(unix))]
fn open_descriptor(_: i32, number: &[u8]) -> Result<Opened, Vec<Vec<u8>>> {
    Err(vec![inaccessible(number)])
}

/// What `/proc/self/fdinfo/FD` says of a descriptor: its offset, the
/// `pos:` line, and whether its access mode, the low two bits of the octal
/// `flags:` line, is write-only. A line that cannot be read counts as 0.
#[cfg(target_os = "linux")]
struct DescriptorInfo {
    pos: u64,
    write_only: bool,
}

#[cfg(target_os = "linux")]
impl DescriptorInfo {
    /// The access mode `O_WRONLY`.
    const WRITE_ONLY: u32 = 1;
    /// The bits of the access mode, `O_ACCMODE`.
    const ACCESS_MODE: u32 = 3;

    fn of(fd: i32) -> Self {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap_or_default();
        let field = |name: &str| {
            info.lines()
                .find_map(|line| line.strip_prefix(name))
                .map(str::trim)
        };
        let flags = field("flags:")
            .and_then(|flags| u32::from_str_radix(flags, 8).ok())
            .unwrap_or(0);
        Self {
            pos: field("pos:").and_then(|pos| pos.parse().ok()).unwrap_or(0),
            write_only: flags & Self::ACCESS_MODE == Self::WRITE_ONLY,
        }
    }

    /// `file`, opened anew from the descriptor, moved to where the
    /// descriptor stands.
    fn position(&self, mut file: File) -> std::io::Result<File> {
        use std::io::{Seek, SeekFrom};
        if self.pos > 0 {
            file.seek(SeekFrom::Start(self.pos))?;
        }
        Ok(file)
    }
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
/// it meets an encrypted key and no `-passin` was given; a key read from
/// stdin, which has no name, is asked for with `Enter pass phrase:`.
pub fn prompt_input(name: Option<&[u8]>, io: &mut Io<'_>) -> Option<Passphrase> {
    let prompt = match name {
        Some(name) => [&b"Enter pass phrase for "[..], name, b":"].concat(),
        None => b"Enter pass phrase:".to_vec(),
    };
    prompt_verified(&prompt, false, PROMPT_MAX, "-passin", io)
}

/// How a command asks for the passphrase it encrypts a key with, when a
/// cipher was named and no passphrase option was given: each asks twice,
/// the second time after `Verifying - `.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewPassphrase {
    /// `Enter pass phrase:`: a key written as PKCS#8 by `pkey`, `genpkey`,
    /// and `rsa`.
    Plain,
    /// `Enter pass phrase for PEM:`: a key in its traditional PEM form, from
    /// `ec`, and from `rsa -traditional`.
    ForPem,
    /// `Enter PEM pass phrase:`, which refuses an answer under four bytes
    /// before it asks again: `genrsa`, `pkey -traditional`, `req`, and
    /// `pkcs12`'s keys.
    Pem,
}

/// The fewest bytes the `Enter PEM pass phrase:` prompt takes.
const PEM_PROMPT_MIN: usize = 4;

/// Asks for the passphrase to encrypt a key with, as `kind` asks, twice.
/// `None` when an answer is missing, too short, or cancelled, or the two
/// differ, which the oracle reports with `Verify failure`. `option` names
/// the option that gives the passphrase instead.
pub fn prompt_output(kind: NewPassphrase, option: &str, io: &mut Io<'_>) -> Option<Passphrase> {
    let prompt: &[u8] = match kind {
        NewPassphrase::Plain => b"Enter pass phrase:",
        NewPassphrase::ForPem => b"Enter pass phrase for PEM:",
        NewPassphrase::Pem => b"Enter PEM pass phrase:",
    };
    if kind != NewPassphrase::Pem {
        return prompt_verified(prompt, true, PROMPT_MAX, option, io);
    }
    let first = prompt_verified(prompt, false, PROMPT_MAX, option, io)?;
    if first.len() < PEM_PROMPT_MIN {
        return None;
    }
    let again = [&b"Verifying - "[..], prompt].concat();
    let second = prompt_verified(&again, false, PROMPT_MAX, option, io)?;
    if first.as_slice() != second.as_slice() {
        say!(io.stderr, "Verify failure");
        return None;
    }
    Some(first)
}

/// Asks with `prompt` for a passphrase of at most `max` bytes, and when
/// `verify`, asks again with `Verifying - ` before the prompt. `None` when
/// an answer is missing, too long, or cancelled, or the two differ, which
/// prints `Verify failure`; a cancelled prompt prints `interrupted or
/// cancelled`, the reason the oracle's error stack gives. `option` names
/// the option that gives the passphrase instead, for a terminal whose echo
/// cannot be turned off.
pub fn prompt_verified(
    prompt: &[u8],
    verify: bool,
    max: usize,
    option: &str,
    io: &mut Io<'_>,
) -> Option<Passphrase> {
    match ask_twice(prompt, verify, max, option, io) {
        Ok(passphrase) => Some(passphrase),
        Err(Unanswered::Cancelled) => {
            say!(io.stderr, "interrupted or cancelled");
            None
        }
        Err(Unanswered::Refused) => None,
    }
}

/// Asks as [`prompt_verified`] does, with an answer of at most 1,024 bytes, as
/// `pkcs8` and `pkcs12` ask for their passwords themselves: a cancelled
/// prompt says nothing, for their own line to follow.
pub fn prompt_password(
    prompt: &[u8],
    verify: bool,
    option: &str,
    io: &mut Io<'_>,
) -> Option<Passphrase> {
    ask_twice(prompt, verify, PROMPT_MAX, option, io).ok()
}

/// Why a prompt gave no passphrase.
enum Unanswered {
    /// Missing, too long, refused by the terminal, or two that differ.
    Refused,
    /// Ctrl-C or Ctrl-Z on a terminal.
    Cancelled,
}

/// The answer to `prompt`, and when `verify`, the same answer again after
/// `Verifying - `, or `Verify failure`.
fn ask_twice(
    prompt: &[u8],
    verify: bool,
    max: usize,
    option: &str,
    io: &mut Io<'_>,
) -> Result<Passphrase, Unanswered> {
    let first = ask(prompt, max, option, io)?;
    if !verify {
        return Ok(first);
    }
    let again = [&b"Verifying - "[..], prompt].concat();
    let second = ask(&again, max, option, io)?;
    if first.as_slice() != second.as_slice() {
        say!(io.stderr, "Verify failure");
        return Err(Unanswered::Refused);
    }
    Ok(first)
}

/// What a prompt got.
enum Answer {
    Given(Passphrase),
    /// Stdin ended first, or the answer was too long.
    Refused,
    /// Ctrl-C on a terminal.
    Cancelled,
}

/// Writes `prompt` to stderr, reads the answer from stdin, and ends the
/// prompt's line. On a terminal, echo is off before the prompt shows and
/// while the answer is typed: the terminal's settings are saved with
/// `stty -g` and put back after, however the prompt ends, the process
/// killed included, and Ctrl-C or Ctrl-Z cancels it. When `stty` cannot
/// turn echo off, nothing is read, and the user is told to use `option`.
fn ask(prompt: &[u8], max: usize, option: &str, io: &mut Io<'_>) -> Result<Passphrase, Unanswered> {
    let terminal = io.stdin.is_terminal();
    let quiet = if terminal { Quiet::new() } else { None };
    let _ = io.stderr.write_all(prompt);
    let _ = io.stderr.flush();
    let answer = if terminal && quiet.is_none() {
        None
    } else {
        Some(read_answer(&mut io.stdin, max, terminal))
    };
    drop(quiet);
    say!(io.stderr, "");
    match answer {
        Some(Answer::Given(passphrase)) => Ok(passphrase),
        Some(Answer::Refused) => Err(Unanswered::Refused),
        Some(Answer::Cancelled) => Err(Unanswered::Cancelled),
        None => {
            say!(
                io.stderr,
                "Can't turn off echo to read the pass phrase; give it with ",
                option
            );
            Err(Unanswered::Refused)
        }
    }
}

/// Reads one answer as the oracle reads it: a line of at most `max` bytes
/// before its newline. A NUL ends the answer early, and the oracle, which
/// then sees no newline in the line, reads on and drops what it reads, a
/// few bytes at a time, until a piece holds a newline with no NUL before
/// it; so does a line too long, which is refused. Stdin that ends first
/// refuses the answer. On a `terminal`, Ctrl-C and Ctrl-Z end the read
/// too, and cancel the prompt.
fn read_answer(stdin: &mut crate::Stdin<'_>, max: usize, terminal: bool) -> Answer {
    let ends: &[u8] = if terminal { b"\n\x03\x1a" } else { b"\n" };
    let mut read = |limit| match stdin.read_until(limit, ends) {
        Ok(Some(line)) if terminal && line.last().is_some_and(|end| CANCEL.contains(end)) => {
            Err(Answer::Cancelled)
        }
        Ok(Some(line)) => Ok(line),
        Ok(None) | Err(_) => Err(Answer::Refused),
    };
    let line = match read(max + 1) {
        Ok(line) => line,
        Err(answer) => return answer,
    };
    let answer = c_string(&line);
    if line.get(answer.len()) != Some(&b'\n') {
        loop {
            match read(READ_ON) {
                Ok(piece) if piece.last() == Some(&b'\n') && !piece.contains(&0) => break,
                Ok(_) => {}
                Err(answer) => return answer,
            }
        }
    }
    if answer.len() > max {
        return Answer::Refused;
    }
    Answer::Given(answer)
}

/// A terminal with echo and signals off for a prompt, Ctrl-C and Ctrl-Z
/// ending a line as bytes, and its settings from before, which are put
/// back when this drops or the process dies.
///
/// std cannot catch a signal, so a guard does the putting back: `sh`,
/// started before the terminal changes, holding the saved settings and
/// reading a pipe whose only writer is this process. When this drops, or
/// the process dies of any signal, SIGKILL included, the pipe closes and
/// the guard runs `stty` with the saved settings on the terminal, its
/// stdout, then exits. It ignores the signals a terminal or `kill` sends a
/// process group, so it outlives the process it guards, and SIGTTOU, so
/// it can set a terminal it no longer has in the foreground. It says so on
/// its stderr, a pipe, before the terminal changes, so a signal to the
/// group cannot reach it before it ignores the signal.
struct Quiet {
    saved: String,
    guard: Child,
}

/// The guard's script; `$1` is the saved settings.
const GUARD: &str = r#"trap '' HUP INT QUIT TERM TSTP TTOU; echo >&2; exec 2>/dev/null; read -r x; exec stty "$1" <&1"#;

impl Quiet {
    /// Saves the settings of the terminal on stdin, starts the guard, and
    /// makes the terminal quiet; `None` when `stty` or `sh` is missing or
    /// fails.
    fn new() -> Option<Self> {
        let saved = stty(&["-g"])?.trim().to_string();
        let guard = Command::new("sh")
            .args(["-c", GUARD, "sh", &saved])
            .stdin(Stdio::piped())
            .stdout(terminal()?)
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        let mut quiet = Self { saved, guard };
        let mut ready = quiet.guard.stderr.take()?;
        ready.read_exact(&mut [0]).ok()?;
        stty(&["-echo", "-isig", "eol", "^C", "eol2", "^Z"])?;
        Some(quiet)
    }
}

impl Drop for Quiet {
    /// Closes the guard's pipe and waits for it to put the settings back,
    /// and puts them back itself if the guard did not.
    fn drop(&mut self) {
        drop(self.guard.stdin.take());
        if !self.guard.wait().is_ok_and(|status| status.success()) {
            let _ = stty(&[&self.saved]);
        }
    }
}

/// The terminal on stdin, for the guard to set.
#[cfg(unix)]
fn terminal() -> Option<Stdio> {
    use std::os::fd::AsFd;
    let terminal = std::io::stdin().as_fd().try_clone_to_owned().ok()?;
    Some(Stdio::from(terminal))
}

/// Outside Unix there is no `sh` to guard the terminal.
#[cfg(not(unix))]
fn terminal() -> Option<Stdio> {
    None
}

/// Runs `stty` with `args` on the terminal it inherits as stdin; its
/// output, or `None` when it does not run or fails.
fn stty(args: &[&str]) -> Option<String> {
    let output = Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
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
    fn a_line_that_starts_with_a_nul_is_none_but_on_a_descriptor() {
        let input = |source: &'static [u8], stdin: &'static [u8]| {
            with_io(stdin, |io| {
                fetch("pkey", Some(source), None, "Error", io)
                    .ok()
                    .and_then(|p| p.input.map(|p| p.to_vec()))
            })
            .0
        };
        assert_eq!(input(b"stdin", b"\0\n"), None);
        assert_eq!(input(b"stdin", b"\0secret\n"), None);
        assert_eq!(input(b"stdin", b"\n"), Some(Vec::new()));
        assert_eq!(input(b"stdin", b"s\0\n"), Some(b"s".to_vec()));
        assert_eq!(input(b"fd:0", b"\0\n"), Some(Vec::new()));
        let second = with_io(b"secret\n\0\n", |io| {
            fetch("pkey", Some(b"stdin"), Some(b"stdin"), "Error", io).is_ok()
        });
        assert!(!second.0);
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
