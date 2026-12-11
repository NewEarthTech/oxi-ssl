//! `rand`: random bytes from the operating system's generator, raw, as hex,
//! or as base64 (openssl-rand(1)).
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]): with `-provider base` alone there is no
//! generator, and `rand` fails, saying nothing, as the oracle does.

use std::io::{BufWriter, Write};

use oxi_ssl::pem::base64;
use oxi_ssl::rand::{Rng, SystemRng};

use super::params::{self, Providers};
use super::random::{self, RandomState};
use super::{hex_pair, usage_error};
use crate::Io;
use crate::keys::file::{Access, Output, create_output};
use crate::opts::{self, Entry, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "rand",
    usage: "[options] num[K|M|G|T]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::flag("base64", "Base64 encode output"),
        Entry::flag("hex", "Hex encode output"),
        Entry::flag("n", "Do not output the trailing newline"),
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::Param("num", "Number of bytes to generate"),
    ],
};

/// The most bytes one `rand` writes: 2^61, which `max` asks for.
const MAX: u64 = 1 << 61;

/// Bytes drawn at a time: 1,024 base64 lines of 48 bytes each, so only
/// the last chunk can end in a short, padded line.
const CHUNK: usize = 1024 * 48;

/// Symbols per base64 line.
const BASE64_LINE: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Encoding {
    #[default]
    Raw,
    Hex,
    Base64,
}

/// Why the byte count did not parse.
#[derive(Debug, PartialEq, Eq)]
enum CountError {
    /// Text after the digits other than K, M, G or T.
    Suffix(Vec<u8>),
    /// Digits that are not a 64-bit integer in the base they name.
    Number(ParseError),
    /// The count times its suffix does not fit in 64 bits.
    Overflow(i64),
    /// The count times its suffix is 2^61 or more.
    TooLarge,
    /// Zero bytes.
    Zero,
}

/// Runs `rand`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut random = RandomState::default();
    let code = match generate(args, &mut random, io) {
        Ok(code) | Err(code) => code,
    };
    random.finish(code, io)
}

/// Everything but `-writerand`. `Err` carries the exit code of a command
/// that stopped early, after saying why.
fn generate(args: &[Vec<u8>], random: &mut RandomState, io: &mut Io<'_>) -> Result<u8, u8> {
    let mut encoding = Encoding::Raw;
    let mut newline = true;
    let mut out = None;
    let mut providers = Providers::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => {
                return Err(error(&ParseError::Unknown(name.to_vec()), io));
            }
            Err(parse_error) => return Err(error(&parse_error, io)),
        };
        if random.take(name, value)
            || providers.take(SPEC.command, name, value.unwrap_or_default(), io)?
        {
            continue;
        }
        match name {
            "out" => out = value,
            "base64" => encoding = Encoding::Base64,
            "hex" => encoding = Encoding::Hex,
            "n" => newline = false,
            _ => {}
        }
    }
    let count = match parser.params().as_slice() {
        [] => None,
        [count] => Some(parse_count(count).map_err(|count_error| match count_error {
            CountError::Number(parse_error) => error(&parse_error, io),
            CountError::Zero => error(&ParseError::Incomplete, io),
            CountError::Suffix(suffix) => {
                hint(io, [&b"Invalid size suffix "[..], &suffix].concat())
            }
            CountError::Overflow(n) => hint(io, format!("{n} bytes with suffix overflows")),
            CountError::TooLarge => hint(io, "Request exceeds max allowed output"),
        })?),
        [first, ..] => return Err(error(&ParseError::Extra(first.to_vec()), io)),
    };
    random.load(io)?;
    let mut output = create_output(out, Access::Public, None, io).map_err(|_| 1u8)?;
    // Without the default provider the oracle has no generator to draw
    // from, and says so only in its error stack.
    if !providers.has_default() {
        return Err(1);
    }
    let written = match &mut output {
        Output::File(file, _) => {
            let mut file = BufWriter::new(file);
            write(count, encoding, newline, &mut file).and_then(|()| file.flush())
        }
        Output::Stdout => {
            write(count, encoding, newline, &mut *io.stdout).and_then(|()| io.stdout.flush())
        }
    };
    Ok(match written {
        Ok(()) => 0,
        Err(write_error) => output.failed("rand", &write_error, io.stderr),
    })
}

fn error(parse_error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error(SPEC.command, &SPEC, parse_error, io)
}

/// Prints `line` as is, then the usage hint, as the oracle does for a bad
/// byte count.
fn hint(io: &mut Io<'_>, line: impl AsRef<[u8]>) -> u8 {
    say!(io.stderr, line);
    error(&ParseError::Incomplete, io)
}

/// The byte count: `max`, or digits and an optional K, M, G or T for 2^10,
/// 2^20, 2^30 or 2^40. The digits are read as C's `strtol` reads them in
/// base 0, as the oracle reads them: `010` is 8, and `08` does not parse.
fn parse_count(text: &[u8]) -> Result<u64, CountError> {
    if text == b"max" {
        return Ok(MAX);
    }
    let end = text
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, suffix) = text.split_at(end);
    let shift = match suffix {
        b"" => 0,
        b"K" => 10,
        b"M" => 20,
        b"G" => 30,
        b"T" => 40,
        _ => return Err(CountError::Suffix(suffix.to_vec())),
    };
    let signed = opts::integer(digits).map_err(CountError::Number)?;
    // Digits alone never make a negative number.
    let n = signed.unsigned_abs();
    let count = if shift == 0 {
        n
    } else {
        let count = n
            .checked_mul(1 << shift)
            .ok_or(CountError::Overflow(signed))?;
        if count >= MAX {
            return Err(CountError::TooLarge);
        }
        count
    };
    if count == 0 {
        return Err(CountError::Zero);
    }
    Ok(count)
}

/// Writes `count` random bytes, or nothing but the hex newline when there
/// is no count.
fn write(
    count: Option<u64>,
    encoding: Encoding,
    newline: bool,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let mut left = count.unwrap_or(0);
    let mut buf = vec![0u8; CHUNK];
    while left > 0 {
        let len = usize::try_from(left).map_or(CHUNK, |left| left.min(CHUNK));
        let bytes = buf.get_mut(..len).unwrap_or_default();
        SystemRng
            .fill_bytes(bytes)
            .map_err(|rng_error| std::io::Error::other(rng_error.to_string()))?;
        match encoding {
            Encoding::Raw => out.write_all(bytes)?,
            Encoding::Hex => {
                let text: Vec<u8> = bytes.iter().flat_map(|&byte| hex_pair(byte)).collect();
                out.write_all(&text)?;
            }
            Encoding::Base64 => {
                let symbols = base64::encode(bytes);
                let mut text = Vec::with_capacity(symbols.len() + symbols.len() / BASE64_LINE + 1);
                for line in symbols.as_bytes().chunks(BASE64_LINE) {
                    text.extend_from_slice(line);
                    text.push(b'\n');
                }
                out.write_all(&text)?;
            }
        }
        left -= len as u64;
    }
    if encoding == Encoding::Hex && newline {
        writeln!(out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{CountError, MAX, parse_count};
    use crate::commands::testing::{run, run_bytes};
    use crate::opts::{ParseError, Radix};

    #[test]
    fn counts_take_a_binary_suffix() {
        let counts: Vec<_> = ["1", "01", "010", "1K", "010K", "3M", "2G", "1T", "max"]
            .iter()
            .map(|text| parse_count(text.as_bytes()))
            .collect();
        assert_eq!(
            counts,
            [
                Ok(1),
                Ok(1),
                Ok(8),
                Ok(1024),
                Ok(8 << 10),
                Ok(3 << 20),
                Ok(2 << 30),
                Ok(1 << 40),
                Ok(MAX)
            ]
        );
    }

    #[test]
    fn bad_counts_fail_in_the_oracles_order() {
        let errors: Vec<_> = [
            "1X",
            "K",
            "08",
            "+4",
            "0",
            "0K",
            "9223372036854775808",
            "16777216T",
            "2097152T",
        ]
        .iter()
        .map(|text| parse_count(text.as_bytes()).err())
        .collect();
        assert_eq!(
            errors,
            [
                Some(CountError::Suffix(b"X".to_vec())),
                Some(CountError::Number(ParseError::BadNumber(
                    Vec::new(),
                    Radix::Decimal
                ))),
                Some(CountError::Number(ParseError::BadNumber(
                    b"08".to_vec(),
                    Radix::Octal
                ))),
                Some(CountError::Suffix(b"+4".to_vec())),
                Some(CountError::Zero),
                Some(CountError::Zero),
                Some(CountError::Number(ParseError::BadNumber(
                    b"9223372036854775808".to_vec(),
                    Radix::Decimal
                ))),
                Some(CountError::Overflow(16_777_216)),
                Some(CountError::TooLarge),
            ]
        );
    }

    #[test]
    fn a_count_without_a_suffix_has_no_ceiling() {
        assert_eq!(
            parse_count(b"9223372036854775807"),
            Ok(i64::MAX.unsigned_abs())
        );
    }

    #[test]
    fn raw_and_hex_lengths_are_exact() {
        let (_, raw, _) = run_bytes(&["rand", "5000"], b"");
        let (_, hex, _) = run(&["rand", "-hex", "5000"], b"");
        let (_, bare, _) = run(&["rand", "-hex", "-n", "7"], b"");
        assert_eq!(
            (raw.len(), hex.len(), hex.ends_with('\n'), bare.len()),
            (5000, 10_001, true, 14)
        );
    }

    #[test]
    fn base64_lines_hold_48_bytes() {
        let (_, out, _) = run(&["rand", "-base64", "-n", "100"], b"");
        let lengths: Vec<usize> = out.lines().map(str::len).collect();
        assert_eq!((lengths, out.ends_with("==\n")), (vec![64, 64, 8], true));
    }

    #[test]
    fn no_count_writes_only_the_hex_newline() {
        assert_eq!(
            [
                run(&["rand"], b"").1,
                run(&["rand", "-hex"], b"").1,
                run(&["rand", "-base64"], b"").1
            ],
            ["", "\n", ""]
        );
    }

    #[test]
    fn options_after_the_count_are_extra() {
        let (code, _, err) = run(&["rand", "-hex", "4", "-out", "x"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "rand: Extra option: \"4\"\nrand: Use -help for summary.\n"
            )
        );
    }
}
