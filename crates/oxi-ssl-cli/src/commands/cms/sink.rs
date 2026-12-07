//! Writing a message as it is made: its bytes as they are for DER, or in
//! base64 lines of 64 symbols for PEM and S/MIME, gathered into writes of
//! about 64 KiB, so a message of any size goes out without being held.

use std::io::{self, Write};

use crate::keys::file::Output;

/// How many bytes are gathered before they are written.
const WRITE_AT: usize = 1 << 16;
/// The bytes one base64 line holds.
const LINE: usize = 48;
const SYMBOLS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The output, and what waits to be written to it.
pub struct Sink<'a> {
    output: Output<'a>,
    buffer: Vec<u8>,
    /// The start of a base64 line, fewer than [`LINE`] bytes.
    carry: Vec<u8>,
}

impl<'a> Sink<'a> {
    /// A sink that writes to `output`.
    pub fn new(output: Output<'a>) -> Self {
        Self {
            output,
            buffer: Vec::with_capacity(WRITE_AT + LINE * 2),
            carry: Vec::with_capacity(LINE),
        }
    }

    /// The output, for the message a failed write gives.
    pub fn output(&self) -> &Output<'a> {
        &self.output
    }

    /// Writes `bytes` as they are.
    pub fn raw(&mut self, bytes: &[u8], stdout: &mut dyn Write) -> io::Result<()> {
        if bytes.len() >= WRITE_AT {
            self.flush(stdout)?;
            return self.output.write_all(bytes, stdout);
        }
        self.buffer.extend_from_slice(bytes);
        self.spill(stdout)
    }

    /// Writes `bytes` in base64, carrying on the lines the last call left.
    pub fn encoded(&mut self, mut bytes: &[u8], stdout: &mut dyn Write) -> io::Result<()> {
        if !self.carry.is_empty() {
            let take = (LINE - self.carry.len()).min(bytes.len());
            self.carry.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.carry.len() < LINE {
                return Ok(());
            }
            encode_line(&self.carry, &mut self.buffer);
            self.carry.clear();
        }
        let (lines, rest) = bytes.as_chunks::<LINE>();
        for line in lines {
            encode_line(line, &mut self.buffer);
            self.spill(stdout)?;
        }
        self.carry.extend_from_slice(rest);
        self.spill(stdout)
    }

    /// Ends the base64: the last line, padded, if one is open.
    pub fn end_encoded(&mut self, stdout: &mut dyn Write) -> io::Result<()> {
        if !self.carry.is_empty() {
            encode_line(&self.carry, &mut self.buffer);
            self.carry.clear();
        }
        self.spill(stdout)
    }

    /// Writes what waits.
    pub fn flush(&mut self, stdout: &mut dyn Write) -> io::Result<()> {
        if !self.buffer.is_empty() {
            self.output.write_all(&self.buffer, stdout)?;
            self.buffer.clear();
        }
        Ok(())
    }

    fn spill(&mut self, stdout: &mut dyn Write) -> io::Result<()> {
        if self.buffer.len() >= WRITE_AT {
            self.flush(stdout)?;
        }
        Ok(())
    }
}

/// One base64 line of `bytes`, at most [`LINE`] of them, padded and ended
/// in LF.
fn encode_line(bytes: &[u8], out: &mut Vec<u8>) {
    let (groups, rest) = bytes.as_chunks::<3>();
    for group in groups {
        let word = (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
        out.extend_from_slice(&[
            SYMBOLS[(word >> 18) as usize & 63],
            SYMBOLS[(word >> 12) as usize & 63],
            SYMBOLS[(word >> 6) as usize & 63],
            SYMBOLS[word as usize & 63],
        ]);
    }
    match *rest {
        [a] => {
            let word = u32::from(a) << 16;
            out.extend_from_slice(&[
                SYMBOLS[(word >> 18) as usize & 63],
                SYMBOLS[(word >> 12) as usize & 63],
                b'=',
                b'=',
            ]);
        }
        [a, b] => {
            let word = (u32::from(a) << 16) | (u32::from(b) << 8);
            out.extend_from_slice(&[
                SYMBOLS[(word >> 18) as usize & 63],
                SYMBOLS[(word >> 12) as usize & 63],
                SYMBOLS[(word >> 6) as usize & 63],
                b'=',
            ]);
        }
        _ => {}
    }
    out.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::Sink;
    use crate::keys::file::Output;
    use crate::mime::base64_lines;

    #[test]
    fn base64_in_any_pieces_is_the_whole_in_lines() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for length in [0, 1, 2, 3, 47, 48, 49, 95, 96, 97, 1000] {
            for piece in [1, 5, 48, 100, 70_000] {
                let mut stdout = Vec::new();
                let mut sink = Sink::new(Output::Stdout);
                for chunk in data[..length].chunks(piece) {
                    sink.encoded(chunk, &mut stdout).expect("writes");
                }
                sink.end_encoded(&mut stdout).expect("writes");
                sink.flush(&mut stdout).expect("writes");
                assert_eq!(
                    stdout,
                    base64_lines(&data[..length]),
                    "{length} in {piece}s"
                );
            }
        }
    }
}
