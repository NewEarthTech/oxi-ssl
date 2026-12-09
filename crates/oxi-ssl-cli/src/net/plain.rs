//! What a client reads from the network before TLS starts: a STARTTLS
//! dialogue (`-starttls`) or a proxy's answer to `CONNECT` (`-proxy`).
//! Every byte of it comes from a peer that has not authenticated itself,
//! so it is read through [`Plain`], which hands it out as the oracle's
//! buffered reads do and holds the whole of it to a budget: lines of at
//! most [`PIECE`] bytes, as the oracle's `BIO_gets` reads them, and no
//! more than the budget in all, past which the dialogue fails rather than
//! reading on, where the oracle reads as long as the peer sends.
//!
//! A read that fails ends the input, as the end of the stream does: the
//! oracle's reads give 0 or less either way.

use std::io::{Read, Write};

/// The most bytes one line holds, its `\n` included: the oracle reads lines
/// into a buffer of 16 KiB with its terminating NUL, so a longer line comes
/// as pieces of this many bytes, each a line of its own.
pub const PIECE: usize = 16 * 1024 - 1;

/// The most bytes one socket read takes.
const READ: usize = 16 * 1024;

/// The peer sent more than the budget before TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooMuch;

/// A stream read and written in the clear, its reads held to a budget.
pub struct Plain<'s, S> {
    stream: &'s mut S,
    /// Bytes read but not yet handed out.
    buffered: Vec<u8>,
    /// Where in `buffered` the next byte to hand out is.
    start: usize,
    ended: bool,
    budget: usize,
    /// Every byte read from the stream, those still buffered included.
    pub read: usize,
    /// Every byte written to it.
    pub written: usize,
}

impl<'s, S: Read + Write> Plain<'s, S> {
    /// Reads and writes `stream`, reading at most `budget` bytes.
    pub fn new(stream: &'s mut S, budget: usize) -> Self {
        Self {
            stream,
            buffered: Vec::new(),
            start: 0,
            ended: false,
            budget,
            read: 0,
            written: 0,
        }
    }

    /// Reads once more when nothing is buffered: whether bytes are.
    fn fill(&mut self) -> Result<bool, TooMuch> {
        if self.start < self.buffered.len() {
            return Ok(true);
        }
        if self.ended {
            return Ok(false);
        }
        self.buffered.clear();
        self.start = 0;
        self.buffered.resize(READ, 0);
        let read = loop {
            match self.stream.read(&mut self.buffered) {
                Ok(read) => break read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break 0,
            }
        };
        self.buffered.truncate(read);
        if read == 0 {
            self.ended = true;
            return Ok(false);
        }
        self.read = self.read.saturating_add(read);
        if self.read > self.budget {
            return Err(TooMuch);
        }
        Ok(true)
    }

    /// The next line, its line end included, as `BIO_gets` gives it: at
    /// most [`PIECE`] bytes, ending after a `\n`, at the piece's length, or
    /// where the stream ends; empty once it has ended.
    ///
    /// # Errors
    ///
    /// When the peer sends past the budget.
    pub fn line(&mut self) -> Result<Vec<u8>, TooMuch> {
        let mut line = Vec::new();
        while line.len() < PIECE && self.fill()? {
            let available = self.buffered.get(self.start..).unwrap_or_default();
            let room = PIECE - line.len();
            let (take, ends) = match available.iter().position(|&byte| byte == b'\n') {
                Some(at) if at < room => (at + 1, true),
                _ => (available.len().min(room), false),
            };
            line.extend_from_slice(available.get(..take).unwrap_or_default());
            self.start += take;
            if ends {
                break;
            }
        }
        Ok(line)
    }

    /// What one read gives, as `BIO_read` gives it: the bytes buffered, or
    /// one read of the stream, at most [`PIECE`] bytes; empty once it has
    /// ended.
    ///
    /// # Errors
    ///
    /// When the peer sends past the budget.
    pub fn chunk(&mut self) -> Result<Vec<u8>, TooMuch> {
        if !self.fill()? {
            return Ok(Vec::new());
        }
        let available = self.buffered.get(self.start..).unwrap_or_default();
        let take = available.len().min(PIECE);
        let chunk = available.get(..take).unwrap_or_default().to_vec();
        self.start += take;
        Ok(chunk)
    }

    /// Writes `bytes`. A write that fails is passed over, as the oracle
    /// passes it over, and the read that follows finds the stream ended.
    pub fn send(&mut self, bytes: &[u8]) {
        if self
            .stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .is_ok()
        {
            self.written = self.written.saturating_add(bytes.len());
        }
    }
}

/// `bytes` as C's string functions see them: up to the first NUL.
pub fn c_str(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    bytes.get(..end).unwrap_or_default()
}

/// Whether `haystack`, read as a C string, holds `needle`.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    c_str(haystack)
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{Plain, TooMuch, c_str, contains};

    /// A stream that gives `reads` one per read and keeps what is written.
    struct Script {
        reads: std::collections::VecDeque<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Script {
        fn new(reads: &[&[u8]]) -> Self {
            Self {
                reads: reads.iter().map(|read| read.to_vec()).collect(),
                written: Vec::new(),
            }
        }
    }

    impl std::io::Read for Script {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some(mut read) = self.reads.pop_front() else {
                return Ok(0);
            };
            let len = read.len().min(buffer.len());
            buffer[..len].copy_from_slice(&read[..len]);
            if len < read.len() {
                self.reads.push_front(read.split_off(len));
            }
            Ok(len)
        }
    }

    impl std::io::Write for Script {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn lines_are_pieces_of_the_oracle_s_length() {
        let long = [b"220-".as_slice(), &[b'a'; 20_000], b"\r\n220 ok\r\n"].concat();
        let mut script = Script::new(&[&long]);
        let mut plain = Plain::new(&mut script, 1 << 20);
        let first = plain.line().expect("within budget");
        // BIO_gets with a buffer of 16 KiB: 16,383 bytes and its NUL.
        assert_eq!(first.len(), 16_383);
        let second = plain.line().expect("within budget");
        assert_eq!(second.len(), 20_006 - 16_383);
        assert!(second.ends_with(b"\r\n"));
        assert_eq!(plain.line(), Ok(b"220 ok\r\n".to_vec()));
        assert_eq!(plain.line(), Ok(Vec::new()), "the stream has ended");
        assert_eq!(plain.read, long.len());
    }

    #[test]
    fn a_line_waits_for_its_end_across_reads() {
        let mut script = Script::new(&[b"250-a", b"bc\r\n250 d", b"\r\n"]);
        let mut plain = Plain::new(&mut script, 1 << 20);
        assert_eq!(plain.line(), Ok(b"250-abc\r\n".to_vec()));
        assert_eq!(plain.line(), Ok(b"250 d\r\n".to_vec()));
    }

    #[test]
    fn a_chunk_is_what_is_buffered_or_one_read() {
        let mut script = Script::new(&[b"one\ntwo\n", b"three"]);
        let mut plain = Plain::new(&mut script, 1 << 20);
        assert_eq!(plain.line(), Ok(b"one\n".to_vec()));
        assert_eq!(plain.chunk(), Ok(b"two\n".to_vec()));
        assert_eq!(plain.chunk(), Ok(b"three".to_vec()));
        assert_eq!(plain.chunk(), Ok(Vec::new()));
    }

    #[test]
    fn the_budget_ends_an_endless_peer() {
        let lines: Vec<&[u8]> = vec![b"250-x\r\n"; 10_000];
        let mut script = Script::new(&lines);
        let mut plain = Plain::new(&mut script, 1000);
        let mut result = Ok(Vec::new());
        for _ in 0..10_000 {
            result = plain.line();
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(TooMuch));
        assert!(plain.read <= 1000 + 7, "{}", plain.read);
    }

    #[test]
    fn writes_are_counted() {
        let mut script = Script::new(&[]);
        let mut plain = Plain::new(&mut script, 1);
        plain.send(b"STARTTLS\r\n");
        assert_eq!(plain.written, 10);
        assert_eq!(script.written, b"STARTTLS\r\n");
    }

    #[test]
    fn c_strings_end_at_nul() {
        assert_eq!(c_str(b"250 a\0STARTTLS"), b"250 a");
        assert!(!contains(b"250 a\0STARTTLS", b"STARTTLS"));
        assert!(contains(b"250 XSTARTTLSX", b"STARTTLS"));
        assert!(!contains(b"", b"STARTTLS"));
    }
}
