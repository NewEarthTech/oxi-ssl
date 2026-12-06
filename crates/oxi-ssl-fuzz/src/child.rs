//! The child: the same binary run as `oxi-ssl-fuzz child <target>`.
//!
//! It reads inputs from stdin, each a 32-bit little-endian length and that
//! many bytes, and runs each under `catch_unwind`. It writes a line for
//! each input that fails a check, and a progress line with the count of
//! inputs finished at least every [`FLUSH_EVERY`] inputs and every
//! [`FLUSH_AFTER`], so when the child dies or stalls the parent knows
//! which few inputs were running:
//!
//! ```text
//! panic <index> <file>:<line>:<column>\t<message>
//! mismatch <index> <what differed>
//! progress <inputs finished>
//! done <inputs finished>
//! ```
//!
//! After `done` it exits, which writes the raw profile the parent reads
//! for coverage.

use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::targets::{Outcome, Target};

/// The most inputs between two progress lines.
pub const FLUSH_EVERY: usize = 64;

/// The longest wait between two progress lines while inputs finish.
pub const FLUSH_AFTER: Duration = Duration::from_millis(10);

/// The site and message of the last panic, set by the panic hook.
static LAST_PANIC: Mutex<Option<(String, String)>> = Mutex::new(None);

/// How one input failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The target panicked at `site` with `message`.
    Panic {
        /// `file:line:column`.
        site: String,
        /// The panic message.
        message: String,
    },
    /// What the target wrote back differs from what it read.
    Mismatch(String),
}

impl Failure {
    /// The crash kind: `panic` or `mismatch`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Panic { .. } => "panic",
            Self::Mismatch(_) => "mismatch",
        }
    }

    /// The panic site and message, or what differed.
    pub fn detail(&self) -> String {
        match self {
            Self::Panic { site, message } => format!("{site}\t{message}"),
            Self::Mismatch(detail) => detail.clone(),
        }
    }
}

/// One line the child writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// Input `index` of the batch failed.
    Failed(usize, Failure),
    /// This many inputs have finished.
    Progress(usize),
    /// Every input has finished; the child exits next.
    Done(usize),
}

impl Line {
    /// The line, without its line feed.
    pub fn text(&self) -> String {
        match self {
            Self::Failed(index, Failure::Panic { site, message }) => {
                format!("panic {index} {site}\t{}", one_line(message))
            }
            Self::Failed(index, Failure::Mismatch(detail)) => {
                format!("mismatch {index} {}", one_line(detail))
            }
            Self::Progress(count) => format!("progress {count}"),
            Self::Done(count) => format!("done {count}"),
        }
    }

    /// Parses a line.
    pub fn parse(text: &str) -> Option<Self> {
        let (kind, rest) = text.split_once(' ')?;
        let (number, rest) = rest.split_once(' ').unwrap_or((rest, ""));
        let number: usize = number.parse().ok()?;
        match kind {
            "panic" => {
                let (site, message) = rest.split_once('\t').unwrap_or((rest, ""));
                Some(Self::Failed(
                    number,
                    Failure::Panic {
                        site: site.into(),
                        message: message.into(),
                    },
                ))
            }
            "mismatch" => Some(Self::Failed(number, Failure::Mismatch(rest.into()))),
            "progress" => Some(Self::Progress(number)),
            "done" => Some(Self::Done(number)),
            _ => None,
        }
    }
}

fn one_line(text: &str) -> String {
    text.replace(['\n', '\t'], " ")
}

/// Runs one input and says how it failed, if it did.
pub fn run_one(target: &Target, input: &[u8]) -> Option<Failure> {
    match panic::catch_unwind(AssertUnwindSafe(|| (target.run)(input))) {
        Ok(Outcome::Mismatch(detail)) => Some(Failure::Mismatch(detail)),
        Ok(Outcome::Accepted | Outcome::Rejected) => None,
        Err(_) => {
            let (site, message) = LAST_PANIC
                .lock()
                .ok()
                .and_then(|mut last| last.take())
                .unwrap_or_else(|| ("unknown".into(), String::new()));
            Some(Failure::Panic { site, message })
        }
    }
}

/// Records each panic's site and message instead of printing them.
pub fn quiet_panics() {
    panic::set_hook(Box::new(|info| {
        let site = info.location().map_or_else(
            || "unknown".to_string(),
            |at| format!("{}:{}:{}", at.file(), at.line(), at.column()),
        );
        let message = info
            .payload_as_str()
            .unwrap_or("non-string payload")
            .to_string();
        if let Ok(mut last) = LAST_PANIC.lock() {
            *last = Some((site, message));
        }
    }));
}

/// Serves inputs from stdin until it closes.
///
/// # Errors
///
/// An error reading stdin or writing stdout, which means the parent is
/// gone or sent a torn frame.
pub fn serve(target: &Target) -> std::io::Result<()> {
    quiet_panics();
    let mut input = BufReader::with_capacity(1 << 16, std::io::stdin().lock());
    let mut output = BufWriter::new(std::io::stdout().lock());
    let mut len = [0u8; 4];
    let mut buffer = Vec::new();
    let mut finished = 0;
    let mut flushed = (0, Instant::now());
    while !input.fill_buf()?.is_empty() {
        input.read_exact(&mut len)?;
        buffer.resize(usize::try_from(u32::from_le_bytes(len)).unwrap_or(0), 0);
        input.read_exact(&mut buffer)?;
        if let Some(failure) = run_one(target, &buffer) {
            writeln!(output, "{}", Line::Failed(finished, failure).text())?;
        }
        finished += 1;
        if finished - flushed.0 >= FLUSH_EVERY || flushed.1.elapsed() >= FLUSH_AFTER {
            writeln!(output, "{}", Line::Progress(finished).text())?;
            output.flush()?;
            flushed = (finished, Instant::now());
        }
    }
    writeln!(output, "{}", Line::Done(finished).text())?;
    output.flush()
}

/// Frames `input` the way [`serve`] reads it.
pub fn frame(out: &mut Vec<u8>, input: &[u8]) {
    let len = u32::try_from(input.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(input.get(..len as usize).unwrap_or(input));
}

#[cfg(test)]
mod tests {
    use super::{Failure, Line};

    #[test]
    fn lines_parse_back() {
        let lines = [
            Line::Failed(
                3,
                Failure::Panic {
                    site: "src/a.rs:1:2".into(),
                    message: "index out of bounds".into(),
                },
            ),
            Line::Failed(0, Failure::Mismatch("DER: read 3 bytes, wrote 4".into())),
            Line::Progress(64),
            Line::Done(4096),
        ];
        for line in lines {
            assert_eq!(Line::parse(&line.text()), Some(line));
        }
    }

    #[test]
    fn a_message_with_line_feeds_stays_on_one_line() {
        let line = Line::Failed(
            1,
            Failure::Panic {
                site: "s".into(),
                message: "two\nlines".into(),
            },
        );
        assert!(!line.text().contains('\n'));
    }
}
