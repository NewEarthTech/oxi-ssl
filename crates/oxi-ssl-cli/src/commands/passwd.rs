//! `passwd`: password hashes in the crypt formats (openssl-passwd(1)):
//! MD5-crypt by default, its Apache and AIX variants, and SHA-256 and
//! SHA-512 crypt; see [`crypt`].
//!
//! The passwords come from the command line, from the lines of `-in` or of
//! stdin with `-stdin`, or else from one prompt. Each is cut to 256 bytes,
//! with a warning only for those given on the command line or at the
//! prompt. A line is read as the oracle reads it with `fgets`: a piece of
//! at most 256 bytes, ended early by a newline, then pieces of 8,191 bytes
//! dropped until one holds a newline. A NUL ends the password, and hides
//! a newline after it, and a piece that starts with one ends the input.
//! Without `-salt`, each password gets eight or sixteen random characters
//! of the crypt alphabet.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take_all`]): with `-provider base` alone, no scheme can
//! fetch its digest, and each password fails as the oracle's does.

mod crypt;

use std::io::{Read, Write};

use oxi_ssl::rand::{Rng, SystemRng};
use zeroize::Zeroizing;

use self::crypt::{ALPHABET, Scheme};
use super::params::{self, Providers};
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::file::{Input, open_input};
use crate::keys::pass::prompt_verified;
use crate::opts::{Entry, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "passwd",
    usage: "[options] [password]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Read passwords from file"),
        Entry::flag(
            "noverify",
            "Never verify when reading password from terminal",
        ),
        Entry::flag("stdin", "Read passwords from stdin"),
        Entry::Section("Output options"),
        Entry::flag("quiet", "No warnings"),
        Entry::flag("table", "Format output as table"),
        Entry::flag("reverse", "Switch table columns"),
        Entry::Section("Cryptographic options"),
        Entry::opt("salt", Value::Str, "Use provided salt"),
        Entry::flag("6", "SHA512-based password algorithm"),
        Entry::flag("5", "SHA256-based password algorithm"),
        Entry::flag("apr1", "MD5-based password algorithm, Apache variant"),
        Entry::flag("1", "MD5-based password algorithm"),
        Entry::flag("aixmd5", "AIX MD5-based password algorithm"),
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::Param("password", "Password text to digest (optional)"),
    ],
};

/// The longest password a scheme is given; longer ones are cut.
const MAX_PASSWORD: usize = 256;

/// The longest answer the prompt takes; a longer one fails the command.
const MAX_ANSWER: usize = MAX_PASSWORD + 2;

/// The most bytes the oracle's line reads take after the first piece of a
/// line: `BUFSIZ` less its NUL.
const DROP_PIECE: usize = 8191;

/// Where the passwords come from.
enum Source<'a> {
    /// The command line's parameters.
    Arguments(Vec<&'a [u8]>),
    /// The lines of `-in`.
    File(&'a [u8]),
    /// The lines of stdin.
    Stdin,
    /// One prompt.
    Prompt,
}

/// What the command line asked for.
struct Request<'a> {
    source: Source<'a>,
    scheme: Scheme,
    salt: Option<&'a [u8]>,
    verify: bool,
    quiet: bool,
    table: bool,
    reverse: bool,
    /// Whether the default provider is loaded, whose digests every
    /// scheme hashes with.
    digests: bool,
}

/// Runs `passwd`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match hash_all(args, &mut random, io) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

/// Everything but `-writerand`. `Err` carries the exit code of a command
/// that stopped early, after saying why.
fn hash_all(args: &[Vec<u8>], random: &mut RandomState, io: &mut Io<'_>) -> Result<u8, u8> {
    let mut providers = Providers::default();
    providers.take_all(&SPEC, args, io)?;
    let mut request =
        parse(args, random).map_err(|error| usage_error(SPEC.command, &SPEC, &error, io))?;
    request.digests = providers.has_default();
    random.load(io)?;
    let mut file;
    let reader: &mut dyn Read = match request.source {
        Source::Arguments(ref passwords) => {
            for password in passwords {
                let password = cut(Zeroizing::new(password.to_vec()), request.quiet, io.stderr);
                emit(&request, &password, io.stdout, io.stderr)?;
            }
            return Ok(0);
        }
        Source::Prompt => {
            let verify = request.verify && request.salt.is_none();
            let password =
                prompt_verified(b"Password: ", verify, MAX_ANSWER, "-stdin", io).ok_or(1u8)?;
            let password = cut(password, request.quiet, io.stderr);
            emit(&request, &password, io.stdout, io.stderr)?;
            return Ok(0);
        }
        Source::File(path) => match open_input(Some(path), io).map_err(|_| 1u8)? {
            Input::File(opened) => {
                file = opened;
                &mut file
            }
            Input::Stdin { .. } => &mut io.stdin,
        },
        Source::Stdin => &mut io.stdin,
    };
    let mut lines = Lines::new(reader);
    while let Some(password) = lines.next_password() {
        emit(&request, &password, io.stdout, io.stderr)?;
    }
    Ok(0)
}

/// Reads the command line. Each of `-in`, `-stdin`, and the parameters
/// names the source, and each of the scheme options the scheme, at most
/// once, or the command fails with only the usage hint.
fn parse<'a>(args: &'a [Vec<u8>], random: &mut RandomState) -> Result<Request<'a>, ParseError> {
    let mut source = None;
    let mut scheme = None;
    let mut request = Request {
        source: Source::Prompt,
        scheme: Scheme::Md5,
        salt: None,
        verify: true,
        quiet: false,
        table: false,
        reverse: false,
        digests: true,
    };
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token? {
            Token::Opt(opt, value) => (opt.name, value),
            Token::Unlisted(name) => return Err(ParseError::Unknown(name.to_vec())),
        };
        if random.take(name, value) {
            continue;
        }
        let picked = match name {
            "in" => Some(Source::File(value.unwrap_or_default())),
            "stdin" => Some(Source::Stdin),
            _ => None,
        };
        if let Some(picked) = picked {
            if source.replace(picked).is_some() {
                return Err(ParseError::Incomplete);
            }
            continue;
        }
        let named = match name {
            "1" => Some(Scheme::Md5),
            "apr1" => Some(Scheme::Apr1),
            "aixmd5" => Some(Scheme::AixMd5),
            "5" => Some(Scheme::Sha256),
            "6" => Some(Scheme::Sha512),
            _ => None,
        };
        if let Some(named) = named {
            if scheme.replace(named).is_some() {
                return Err(ParseError::Incomplete);
            }
            continue;
        }
        match name {
            "noverify" => request.verify = false,
            "quiet" => request.quiet = true,
            "table" => request.table = true,
            "reverse" => request.reverse = true,
            "salt" => request.salt = value,
            _ => {}
        }
    }
    let params = parser.params();
    if !params.is_empty() && source.replace(Source::Arguments(params)).is_some() {
        return Err(ParseError::Incomplete);
    }
    request.source = source.unwrap_or(Source::Prompt);
    request.scheme = scheme.unwrap_or(Scheme::Md5);
    Ok(request)
}

/// `password` cut to [`MAX_PASSWORD`] bytes, with the oracle's warning
/// unless `quiet`.
fn cut(
    mut password: Zeroizing<Vec<u8>>,
    quiet: bool,
    stderr: &mut dyn Write,
) -> Zeroizing<Vec<u8>> {
    if password.len() > MAX_PASSWORD {
        if !quiet {
            say!(
                stderr,
                format!("Warning: truncating password to {MAX_PASSWORD} characters")
            );
        }
        password.truncate(MAX_PASSWORD);
    }
    password
}

/// Hashes one password and prints it.
///
/// # Errors
///
/// The exit code 1 when the salt is refused, after saying so.
fn emit(
    request: &Request<'_>,
    password: &[u8],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<(), u8> {
    if !request.digests {
        say!(stderr, "Error computing password hash");
        return Err(1);
    }
    let drawn;
    let salt = match request.salt {
        Some(salt) => salt,
        None => {
            drawn = random_salt(request.scheme.salt_len()).map_err(|()| {
                say!(stderr, "Error computing password hash");
                1u8
            })?;
            &drawn
        }
    };
    let Some(hash) = crypt::crypt(request.scheme, password, salt) else {
        say!(stderr, "Error computing password hash");
        return Err(1);
    };
    let mut line = Zeroizing::new(Vec::with_capacity(password.len() + hash.len() + 2));
    match (request.table, request.reverse) {
        (false, _) => line.extend_from_slice(&hash),
        (true, false) => {
            line.extend_from_slice(password);
            line.push(b'\t');
            line.extend_from_slice(&hash);
        }
        (true, true) => {
            line.extend_from_slice(&hash);
            line.push(b'\t');
            line.extend_from_slice(password);
        }
    }
    line.push(b'\n');
    let _ = stdout.write_all(&line);
    Ok(())
}

/// `len` random characters of the crypt alphabet, from the low six bits of
/// each random byte. A salt is printed, so it is public.
fn random_salt(len: usize) -> Result<Vec<u8>, ()> {
    let mut bytes = vec![0u8; len];
    SystemRng.fill_bytes(&mut bytes).map_err(|_| ())?;
    Ok(bytes
        .iter()
        .map(|&byte| ALPHABET[usize::from(byte & 0x3f)])
        .collect())
}

/// The passwords of a file or of stdin, one a line, read as the oracle
/// reads them; see the module's notes. What is read waits in a wiped
/// buffer, so no copy of a password outlives the command.
struct Lines<'a> {
    reader: &'a mut dyn Read,
    buffer: Zeroizing<[u8; READ_SIZE]>,
    start: usize,
    filled: usize,
    end: bool,
    done: bool,
}

/// The bytes the password reader asks for at a time: no fewer than std's
/// stdin buffer holds, so a password read from stdin never passes through
/// that buffer, which is never wiped.
const READ_SIZE: usize = crate::stream::MIN_READ;

impl<'a> Lines<'a> {
    fn new(reader: &'a mut dyn Read) -> Self {
        Self {
            reader,
            buffer: Zeroizing::new([0; READ_SIZE]),
            start: 0,
            filled: 0,
            end: false,
            done: false,
        }
    }

    /// The next password, or `None` at the end of the input.
    fn next_password(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        if self.done {
            return None;
        }
        let first = self.piece(MAX_PASSWORD);
        let mut password = c_string(&first);
        if password.is_empty() {
            self.done = true;
            return None;
        }
        if let Some(newline) = password.iter().position(|&byte| byte == b'\n') {
            password.truncate(newline);
            return Some(password);
        }
        loop {
            let dropped = self.piece(DROP_PIECE);
            let text = c_string(&dropped);
            if text.is_empty() {
                self.done = true;
                break;
            }
            if text.contains(&b'\n') {
                break;
            }
        }
        Some(password)
    }

    /// At most `max` bytes, ending at the first newline: what `fgets`
    /// reads. Empty at the end of the input or on a read error.
    fn piece(&mut self, max: usize) -> Zeroizing<Vec<u8>> {
        let mut piece = Zeroizing::new(Vec::with_capacity(max));
        while piece.len() < max {
            if self.start == self.filled && !self.refill() {
                break;
            }
            let Some(&byte) = self.buffer.get(self.start) else {
                break;
            };
            self.start += 1;
            piece.push(byte);
            if byte == b'\n' {
                break;
            }
        }
        piece
    }

    /// Reads more input over what the buffer held. False at the end of
    /// the input or on a read error.
    fn refill(&mut self) -> bool {
        while !self.end {
            match self.reader.read(&mut self.buffer[..]) {
                Ok(0) => self.end = true,
                Ok(read) => {
                    self.start = 0;
                    self.filled = read;
                    return true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => self.end = true,
            }
        }
        false
    }
}

/// `bytes` up to the first NUL, as C reads a string.
fn c_string(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    Zeroizing::new(bytes.get(..end).unwrap_or_default().to_vec())
}

#[cfg(test)]
mod tests {
    use super::Lines;
    use crate::commands::testing::run;

    fn lines(mut input: &[u8]) -> Vec<Vec<u8>> {
        let mut lines = Lines::new(&mut input);
        std::iter::from_fn(|| lines.next_password().map(|line| line.to_vec())).collect()
    }

    /// A reader that hands out at most three bytes a call, and keeps the
    /// smallest read it was asked for.
    struct Trickle<'a> {
        data: &'a [u8],
        smallest: usize,
    }

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.smallest = self.smallest.min(buf.len());
            let n = buf.len().min(3).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// No read asks for less than std's stdin buffer holds, which a read
    /// that size bypasses, so no password is left in that buffer.
    #[test]
    fn passwords_are_never_read_through_a_small_read() {
        let mut reader = Trickle {
            data: b"first\nsecond\n",
            smallest: usize::MAX,
        };
        let mut lines = Lines::new(&mut reader);
        let read: Vec<Vec<u8>> =
            std::iter::from_fn(|| lines.next_password().map(|line| line.to_vec())).collect();
        assert_eq!(
            (read, reader.smallest),
            (vec![b"first".to_vec(), b"second".to_vec()], 8 * 1024)
        );
    }

    #[test]
    fn lines_end_at_a_nul_and_hide_the_newline_after_it() {
        assert_eq!(lines(b"a\0b\nc\nd\n"), [b"a".to_vec(), b"d".to_vec()]);
        assert_eq!(lines(b"a\0b\n\0x\nc\n"), [b"a".to_vec()]);
        assert_eq!(lines(b"\0\nc\n"), Vec::<Vec<u8>>::new());
        assert_eq!(lines(b"abc\0"), [b"abc".to_vec()]);
        assert_eq!(
            lines(b"a\r\n\nc"),
            [b"a\r".to_vec(), b"".to_vec(), b"c".to_vec()]
        );
    }

    #[test]
    fn long_lines_keep_their_first_256_bytes() {
        let mut input = vec![b'b'; 300];
        input.extend_from_slice(b"\nc\n");
        assert_eq!(lines(&input), [vec![b'b'; 256], b"c".to_vec()]);
        // A NUL in the first piece hides the newline after it only when
        // the newline falls in the same piece.
        for (k, kept) in [(254, false), (255, true), (256, false)] {
            let mut input = vec![b'b'; k];
            input.extend_from_slice(b"\0\nc\n");
            assert_eq!(lines(&input).len(), if kept { 2 } else { 1 }, "{k}");
        }
    }

    #[test]
    fn pieces_after_the_first_are_8191_bytes() {
        let counts: Vec<usize> = [8189, 8190, 8191, 8192]
            .iter()
            .map(|&t| {
                let mut input = vec![b'a'; 256];
                input.extend(std::iter::repeat_n(b'x', t));
                input.extend_from_slice(b"\0\nc\nd\n");
                lines(&input).len()
            })
            .collect();
        assert_eq!(counts, [2, 3, 1, 2]);
    }

    #[test]
    fn sources_and_schemes_are_named_once() {
        for args in [
            &["passwd", "-1", "-5", "x"][..],
            &["passwd", "-1", "-1", "x"],
            &["passwd", "-stdin", "-stdin"],
            &["passwd", "-in", "a", "-in", "a"],
            &["passwd", "-stdin", "x"],
        ] {
            let (code, out, err) = run(args, b"");
            assert_eq!(
                (code, out.as_str(), err.as_str()),
                (1, "", "passwd: Use -help for summary.\n"),
                "{args:?}"
            );
        }
    }

    #[test]
    fn command_line_passwords_are_cut_with_a_warning() {
        let long = "a".repeat(300);
        let (code, out, err) = run(&["passwd", "-table", "-salt", "ab", &long], b"");
        assert_eq!(code, 0);
        assert_eq!(err, "Warning: truncating password to 256 characters\n");
        assert_eq!(
            out,
            format!("{}\t$1$ab$LxE4/3MvRyoxmYesLUVlH.\n", "a".repeat(256))
        );
        let (_, _, quiet) = run(&["passwd", "-quiet", "-salt", "ab", &long], b"");
        assert_eq!(quiet, "");
    }

    #[test]
    fn the_prompt_verifies_unless_a_salt_is_given() {
        assert_eq!(
            run(&["passwd", "-salt", "ab"], b"pw\n"),
            (
                0,
                "$1$ab$b2XAKzcGJvTR.javvk3280\n".into(),
                "Password: \n".into()
            )
        );
        assert_eq!(
            run(&["passwd"], b"pw\nqq\n"),
            (
                1,
                String::new(),
                "Password: \nVerifying - Password: \nVerify failure\n".into()
            )
        );
        let (code, out, _) = run(&["passwd", "-5"], b"pw\npw\n");
        assert_eq!((code, out.len()), (0, 3 + 16 + 1 + 43 + 1));
    }

    #[test]
    fn the_prompt_takes_258_bytes() {
        for (len, code) in [(258, 0), (259, 1)] {
            let mut input = vec![b'b'; len];
            input.push(b'\n');
            let (got, _, _) =
                super::super::testing::run_bytes(&["passwd", "-noverify", "-salt", "ab"], &input);
            assert_eq!(got, code, "{len}");
        }
    }

    #[test]
    fn random_salts_are_fresh_per_password() {
        let (code, out, _) = run(&["passwd", "-6", "a", "a"], b"");
        let salts: Vec<&str> = out
            .lines()
            .filter_map(|line| line.split('$').nth(2))
            .collect();
        assert_eq!(code, 0);
        assert_eq!(salts.len(), 2);
        assert_ne!(salts[0], salts[1]);
        assert!(salts.iter().all(
            |salt| salt.len() == 16 && salt.bytes().all(|byte| super::ALPHABET.contains(&byte))
        ));
    }

    #[test]
    fn random_salts_draw_from_the_whole_alphabet() {
        let drawn: Vec<u8> = (0..20)
            .flat_map(|_| super::random_salt(16).unwrap_or_default())
            .collect();
        assert_eq!(drawn.len(), 320);
        assert!(
            drawn
                .iter()
                .any(|byte| super::ALPHABET[32..].contains(byte))
        );
        assert!(
            drawn
                .iter()
                .any(|byte| super::ALPHABET[..32].contains(byte))
        );
    }

    #[test]
    fn stdin_and_in_each_name_the_source() {
        assert_eq!(
            run(&["passwd", "-stdin", "-salt", "ab"], b"a\n"),
            (0, "$1$ab$NM4FR4Dl/CzoTSJTd3YJ3.\n".into(), String::new())
        );
        assert_eq!(
            run(&["passwd", "-in", "-", "-salt", "ab"], b"a\n"),
            (0, "$1$ab$NM4FR4Dl/CzoTSJTd3YJ3.\n".into(), String::new())
        );
    }

    #[test]
    fn a_refused_salt_stops_the_command() {
        assert_eq!(
            run(&["passwd", "-5", "-salt", "", "a", "b"], b""),
            (1, String::new(), "Error computing password hash\n".into())
        );
    }
}
