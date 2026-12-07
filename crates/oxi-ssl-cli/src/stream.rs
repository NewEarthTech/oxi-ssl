//! Reading lines from a stream without leaving a copy of them behind, and
//! standard input as the commands read it.
//!
//! A passphrase is the first line of a file, a descriptor, or stdin. The
//! line is read in reads of at least 8 KiB into a buffer wiped on drop, so
//! it never passes through std's 8 KiB stdin buffer, which a smaller read
//! fills and which is never wiped. Whatever such a read took past the line
//! is held and handed out before the stream itself, so the data after a
//! passphrase on stdin is still there for the command, as the oracle
//! leaves it.

use std::io::{ErrorKind, Read};

use zeroize::Zeroizing;

/// The fewest bytes one read asks for: the size of std's stdin buffer,
/// which a read at least that large bypasses.
pub const MIN_READ: usize = 8 * 1024;

/// The most bytes a command reads of an input it takes whole: a key, a
/// request, a certificate, a parameter file, or a configuration file. The
/// oracle reads some of them for as long as they last, so that `/dev/zero`
/// never ends; no real one comes near 16 MiB.
pub const MAX_INPUT: u64 = 16 << 20;

/// A stream and the bytes read from it that no one has taken yet, held in
/// a buffer wiped on drop.
pub struct Held<R> {
    stream: R,
    held: Zeroizing<Vec<u8>>,
    at: usize,
}

impl<R: Read> Held<R> {
    /// `stream`, with nothing held yet.
    pub fn new(stream: R) -> Self {
        Self {
            stream,
            held: Zeroizing::new(Vec::new()),
            at: 0,
        }
    }

    /// The next line, as C's `fgets` reads it into a buffer of `max + 1`
    /// bytes: up to and including the next newline, or `max` bytes, or the
    /// rest of the stream, whichever comes first. `None` when the stream
    /// has no byte left. The bytes after the line stay held.
    ///
    /// # Errors
    ///
    /// The first read error other than an interruption.
    pub fn read_line(&mut self, max: usize) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        self.read_until(max, b"\n")
    }

    /// The next line as [`Held::read_line`] reads it, where any byte of
    /// `ends` ends a line as a newline does.
    ///
    /// # Errors
    ///
    /// The first read error other than an interruption.
    pub fn read_until(
        &mut self,
        max: usize,
        ends: &[u8],
    ) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        loop {
            let waiting = self.held.get(self.at..).unwrap_or_default();
            let rest = waiting.len();
            let end = match waiting
                .iter()
                .take(max)
                .position(|byte| ends.contains(byte))
            {
                Some(newline) => Some(newline + 1),
                None if rest >= max => Some(max),
                None => None,
            };
            if let Some(end) = end {
                return Ok(Some(self.take(end)));
            }
            if self.fill()? == 0 {
                return Ok((rest > 0).then(|| self.take(rest)));
            }
        }
    }

    /// Every held byte, which the stream no longer holds, without reading
    /// more.
    pub fn take_held(&mut self) -> Zeroizing<Vec<u8>> {
        let rest = self.held.len() - self.at.min(self.held.len());
        self.take(rest)
    }

    /// Drops every held byte, as a buffered reader that is thrown away
    /// drops what it read ahead.
    pub fn discard(&mut self) {
        self.held = Zeroizing::new(Vec::new());
        self.at = 0;
    }

    /// The next `len` held bytes, in a wiped buffer of their own.
    fn take(&mut self, len: usize) -> Zeroizing<Vec<u8>> {
        let start = self.at;
        let end = (start + len).min(self.held.len());
        let mut line = Zeroizing::new(Vec::with_capacity(end - start));
        line.extend_from_slice(self.held.get(start..end).unwrap_or_default());
        self.at = end;
        line
    }

    /// Reads at least [`MIN_READ`] bytes' room from the stream, after the
    /// bytes still held, into a new wiped buffer; the old one is wiped as
    /// it drops. Returns how many bytes came, 0 at the end of the stream.
    fn fill(&mut self) -> std::io::Result<usize> {
        let waiting = self.held.get(self.at..).unwrap_or_default();
        let mut buffer = Zeroizing::new(Vec::with_capacity(waiting.len() + MIN_READ));
        buffer.extend_from_slice(waiting);
        let filled = buffer.len();
        let capacity = buffer.capacity();
        buffer.resize(capacity, 0);
        loop {
            match self
                .stream
                .read(buffer.get_mut(filled..).unwrap_or_default())
            {
                Ok(read) => {
                    buffer.truncate(filled + read);
                    self.held = buffer;
                    self.at = 0;
                    return Ok(read);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

impl<R: Read> Read for Held<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let waiting = self.held.get(self.at..).unwrap_or_default();
        if waiting.is_empty() {
            return self.stream.read(buf);
        }
        let n = waiting.len().min(buf.len());
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(waiting.get(..n).unwrap_or_default());
        self.at += n;
        Ok(n)
    }
}

/// Standard input as a command reads it: the stream, after whatever a
/// passphrase read took past its line, whether it is a terminal, where a
/// passphrase prompt turns echo off, and whether it is the process's own,
/// which a networked command reads from a thread of its own while the
/// connection runs.
pub struct Stdin<'a> {
    held: Held<&'a mut dyn Read>,
    terminal: bool,
    process: bool,
}

impl<'a> Stdin<'a> {
    /// `stream`, which is not a terminal or the process's stdin.
    pub fn new(stream: &'a mut dyn Read) -> Self {
        Self {
            held: Held::new(stream),
            terminal: false,
            process: false,
        }
    }

    /// `stream`, the process's standard input, a terminal or not.
    pub fn process(stream: &'a mut dyn Read, terminal: bool) -> Self {
        Self {
            held: Held::new(stream),
            terminal,
            process: true,
        }
    }

    /// Whether standard input is a terminal.
    pub fn is_terminal(&self) -> bool {
        self.terminal
    }

    /// Whether this is the process's standard input, which another reader
    /// of the same descriptor may read after the bytes held here.
    pub fn is_process(&self) -> bool {
        self.process
    }

    /// The bytes a line read took past its line, which are read before the
    /// stream; see [`Held::take_held`].
    pub fn take_held(&mut self) -> Zeroizing<Vec<u8>> {
        self.held.take_held()
    }

    /// The next line; see [`Held::read_line`].
    ///
    /// # Errors
    ///
    /// The first read error other than an interruption.
    pub fn read_line(&mut self, max: usize) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        self.held.read_line(max)
    }

    /// The next line, ended by any byte of `ends`; see [`Held::read_until`].
    ///
    /// # Errors
    ///
    /// The first read error other than an interruption.
    pub fn read_until(
        &mut self,
        max: usize,
        ends: &[u8],
    ) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        self.held.read_until(max, ends)
    }

    /// Drops whatever a line read took past its line.
    pub fn discard(&mut self) {
        self.held.discard();
    }
}

impl Read for Stdin<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.held.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::Held;

    /// A reader that hands out at most three bytes a call.
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(3).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn line(held: &mut Held<Trickle<'_>>, max: usize) -> Option<Vec<u8>> {
        held.read_line(max).ok().flatten().map(|line| line.to_vec())
    }

    #[test]
    fn lines_end_after_a_newline_or_at_the_limit() {
        let mut held = Held::new(Trickle(b"secret\nnext\nabcdefgh"));
        assert_eq!(line(&mut held, 1023), Some(b"secret\n".to_vec()));
        assert_eq!(line(&mut held, 1023), Some(b"next\n".to_vec()));
        assert_eq!(line(&mut held, 5), Some(b"abcde".to_vec()));
        assert_eq!(line(&mut held, 1023), Some(b"fgh".to_vec()));
        assert_eq!(line(&mut held, 1023), None);
    }

    /// A reader that hands out its bytes, then fails, as a stream with
    /// nothing more to read yet blocks.
    struct ThenFail<'a>(&'a [u8]);

    impl Read for ThenFail<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("read past the line"));
            }
            let n = buf.len().min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn a_line_at_the_limit_ends_without_another_read() {
        let mut held = Held::new(ThenFail(b"abcde"));
        let line = held.read_line(5).ok().flatten().map(|line| line.to_vec());
        assert_eq!(line, Some(b"abcde".to_vec()));
    }

    #[test]
    fn any_end_byte_ends_a_line() {
        let mut held = Held::new(Trickle(b"sec\x03more\nrest"));
        let mut next = || {
            held.read_until(1023, b"\n\x03")
                .ok()
                .flatten()
                .map(|line| line.to_vec())
        };
        assert_eq!(next(), Some(b"sec\x03".to_vec()));
        assert_eq!(next(), Some(b"more\n".to_vec()));
        assert_eq!(next(), Some(b"rest".to_vec()));
        assert_eq!(next(), None);
    }

    #[test]
    fn what_a_line_read_took_past_its_line_is_read_next() {
        let mut held = Held::new(&b"pass\nDATA"[..]);
        assert_eq!(
            held.read_line(1023)
                .ok()
                .flatten()
                .map(|line| line.to_vec()),
            Some(b"pass\n".to_vec())
        );
        let mut rest = Vec::new();
        assert_eq!(held.read_to_end(&mut rest).ok(), Some(4));
        assert_eq!(rest, b"DATA");
    }

    #[test]
    fn discarding_drops_the_read_ahead() {
        let mut held = Held::new(&b"pass\nDATA"[..]);
        let _ = held.read_line(1023);
        held.discard();
        let mut rest = Vec::new();
        assert_eq!(held.read_to_end(&mut rest).ok(), Some(0));
    }
}
