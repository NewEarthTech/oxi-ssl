//! Base64 as `enc -a` writes and reads it: the oracle's base64 filter
//! (BIO_f_base64(3)) over its encode and decode routines
//! (EVP_EncodeInit(3)).
//!
//! Writing, 48 bytes become a line of 64 symbols and a newline, and the
//! last, shorter group of bytes its own padded line; with `-A` there are no
//! newlines at all. Empty input writes nothing.
//!
//! Reading follows what the oracle does, found by running it
//! (docs/research/cli-enc.md, "Base64"):
//!
//! - Without `-A`, decoding starts at the first whole line, newline
//!   included, of at most 1,024 bytes that decoded alone gives output
//!   before any error, or no error and no `-` before its first symbol: a
//!   blank line starts it, and so does a line whose first 64 symbols
//!   decode before a bad byte, which then ends the data. Lines before it are skipped; with no such line nothing is
//!   decoded.
//! - From there, white space (space, tab, carriage return, newline) is
//!   skipped, and symbols are decoded 64 at a time. The input is read in
//!   blocks of 1,024 bytes counted from its start; at the end of a block a
//!   partial run of symbols whose length is a multiple of 4 is decoded too,
//!   and any other is kept for the next block. A run left at the end of
//!   the input is dropped.
//! - Padding ends the data: a symbol after it is an error. A `-` at a
//!   group boundary ends it too, and the rest of the input is ignored; a
//!   `-` inside a group, a misplaced `=`, and any other byte are errors.
//! - An error drops everything decoded from its block and ends the data,
//!   without failing the command.

use zeroize::{Zeroize, Zeroizing};

/// The symbols of one encoded line.
const LINE: usize = 64;

/// The bytes the oracle reads from its input at a time.
pub const BLOCK: usize = 1024;

/// The symbols decoded at a time.
const CHUNK: usize = 64;

/// The longest line, newline included, that can start the data.
const START_LINE_MAX: usize = 1024;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// What one input byte is to the decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Symbol(u8),
    Pad,
    Space,
    End,
    Invalid,
}

fn class(byte: u8) -> Class {
    match byte {
        b'A'..=b'Z' => Class::Symbol(byte - b'A'),
        b'a'..=b'z' => Class::Symbol(byte - b'a' + 26),
        b'0'..=b'9' => Class::Symbol(byte - b'0' + 52),
        b'+' => Class::Symbol(62),
        b'/' => Class::Symbol(63),
        b'=' => Class::Pad,
        b' ' | b'\t' | b'\r' | b'\n' => Class::Space,
        b'-' => Class::End,
        _ => Class::Invalid,
    }
}

/// Base64 encoding, fed in pieces of any length.
///
/// As the oracle's encoder does, it writes a line only once it holds the
/// line's 48 bytes, and the last bytes when it finishes: a run that fails
/// before then leaves the partial line unwritten.
pub struct Encoder {
    /// Whether lines end after 64 symbols and at the end.
    lines: bool,
    /// The bytes of the line being gathered.
    line: Zeroizing<[u8; LINE_BYTES]>,
    line_len: usize,
}

/// The bytes a line of 64 symbols encodes.
const LINE_BYTES: usize = LINE / 4 * 3;

impl Encoder {
    /// An encoder that breaks lines unless `one_line` (`-A`).
    pub fn new(one_line: bool) -> Self {
        Self {
            lines: !one_line,
            line: Zeroizing::new([0; LINE_BYTES]),
            line_len: 0,
        }
    }

    /// Encodes `input`, appending every whole line's symbols to `out`.
    pub fn update(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &byte in input {
            if let Some(slot) = self.line.get_mut(self.line_len) {
                *slot = byte;
            }
            self.line_len += 1;
            if self.line_len == LINE_BYTES {
                self.emit(out);
            }
        }
    }

    /// Writes the last bytes, padded, as a line of their own.
    pub fn finish(mut self, out: &mut Vec<u8>) {
        if self.line_len > 0 {
            self.emit(out);
        }
    }

    /// Writes the gathered bytes as one line, the last group padded, and
    /// starts the next.
    fn emit(&mut self, out: &mut Vec<u8>) {
        for group in self.line.get(..self.line_len).unwrap_or_default().chunks(3) {
            let byte = |i: usize| u32::from(group.get(i).copied().unwrap_or(0));
            let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
            for i in 0..4 {
                let symbol = if i <= group.len() {
                    ALPHABET[((bits >> (18 - 6 * i)) & 63) as usize]
                } else {
                    b'='
                };
                out.push(symbol);
            }
        }
        if self.lines {
            out.push(b'\n');
        }
        self.line.zeroize();
        self.line_len = 0;
    }
}

/// Where the decoder is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Looking for the line that starts the data.
    Seeking,
    /// Decoding.
    Decoding,
    /// The data ended, by padding, a `-`, or an error.
    Done,
}

/// Base64 decoding as the oracle reads `enc -a -d` input, fed in pieces of
/// any length; see the module docs.
pub struct Decoder {
    state: State,
    /// Bytes of the input seen, which places the block boundaries.
    position: u64,
    /// The line being examined while seeking, kept only while it could
    /// still start the data.
    line: Vec<u8>,
    /// Whether the current line has grown too long or holds a byte that
    /// cannot start the data.
    line_bad: bool,
    /// The bytes of the current block, from the start of the data.
    block: Vec<u8>,
    /// Symbol values, `=` as 64, waiting to be decoded.
    run: Vec<u8>,
    /// Whether padding was met.
    padded: bool,
    /// Whether the data ended with an error.
    failed: bool,
    /// Symbols decoded or waiting, for telling a start line.
    symbols: usize,
    /// Bytes decoded, for telling a start line.
    produced: usize,
}

/// The value a padding symbol is kept as in a run.
const PAD: u8 = 64;

impl Decoder {
    /// A decoder that looks for its start line unless `one_line` (`-A`).
    pub fn new(one_line: bool) -> Self {
        Self {
            state: if one_line {
                State::Decoding
            } else {
                State::Seeking
            },
            position: 0,
            line: Vec::new(),
            line_bad: false,
            block: Vec::with_capacity(BLOCK),
            run: Vec::with_capacity(CHUNK),
            padded: false,
            failed: false,
            symbols: 0,
            produced: 0,
        }
    }

    /// Whether the data has ended, so no more input is needed.
    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Feeds `input`, appending the output of every block it completes.
    pub fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        for &byte in input {
            if self.state == State::Done {
                return;
            }
            self.position += 1;
            let block_end = self.position.is_multiple_of(BLOCK as u64);
            match self.state {
                State::Seeking => self.seek(byte),
                State::Decoding => self.block.push(byte),
                State::Done => {}
            }
            if block_end && self.state == State::Decoding {
                let _ = self.end_block(out);
            }
        }
    }

    /// Ends the input: decodes the last block, and drops a run that is
    /// not whole groups.
    pub fn finish(&mut self, out: &mut Zeroizing<Vec<u8>>) {
        if self.state == State::Decoding {
            let _ = self.end_block(out);
        }
        self.state = State::Done;
    }

    /// Examines one byte of the line being sought.
    fn seek(&mut self, byte: u8) {
        if !self.line_bad {
            self.line.push(byte);
            if self.line.len() > START_LINE_MAX {
                self.line_bad = true;
                self.line.clear();
            }
        }
        if byte != b'\n' {
            return;
        }
        if !self.line_bad && starts_data(&self.line) {
            self.block = core::mem::take(&mut self.line);
            self.state = State::Decoding;
        }
        self.line.clear();
        self.line_bad = false;
    }

    /// Decodes the block read so far, as one call of the oracle's decoder.
    /// Whether a `-` ended the data.
    fn end_block(&mut self, out: &mut Zeroizing<Vec<u8>>) -> bool {
        let block = core::mem::take(&mut self.block);
        let mut decoded = Zeroizing::new(Vec::with_capacity(block.len()));
        let mut ended = false;
        for &byte in &block {
            match class(byte) {
                Class::Space => {}
                Class::Symbol(value) => {
                    if self.padded {
                        return self.fail();
                    }
                    self.symbols += 1;
                    self.run.push(value);
                }
                Class::Pad => {
                    self.padded = true;
                    self.run.push(PAD);
                }
                Class::End if self.run.len().is_multiple_of(4) => {
                    ended = true;
                    break;
                }
                Class::End | Class::Invalid => return self.fail(),
            }
            if self.run.len() == CHUNK && !self.decode_run(&mut decoded) {
                return self.fail();
            }
        }
        if self.run.len().is_multiple_of(4) && !self.decode_run(&mut decoded) {
            return self.fail();
        }
        out.extend_from_slice(&decoded);
        self.block = block;
        self.block.clear();
        if ended || (self.padded && self.run.is_empty()) {
            self.state = State::Done;
        }
        ended
    }

    /// Decodes the waiting run of whole groups into `out`. False when a
    /// group is padded anywhere but at its end.
    fn decode_run(&mut self, out: &mut Vec<u8>) -> bool {
        for group in self.run.chunks(4) {
            let [a, b, c, d] = [0, 1, 2, 3].map(|i| group.get(i).copied().unwrap_or(PAD));
            if a == PAD || b == PAD || (c == PAD && d != PAD) {
                return false;
            }
            let bits = u32::from(a) << 18
                | u32::from(b) << 12
                | u32::from(c & 63) << 6
                | u32::from(d & 63);
            let len = if c == PAD {
                1
            } else if d == PAD {
                2
            } else {
                3
            };
            out.extend_from_slice(bits.to_be_bytes().get(1..1 + len).unwrap_or_default());
            self.produced += len;
        }
        self.run.clear();
        true
    }

    /// Ends the data with an error; returns that no `-` ended it.
    fn fail(&mut self) -> bool {
        self.failed = true;
        self.state = State::Done;
        self.run.clear();
        self.block.clear();
        false
    }
}

/// Whether `line` can start the data: decoded alone, it gives output
/// before any error, or gives no error and is not ended by a `-` before
/// its first symbol. A blank line can.
fn starts_data(line: &[u8]) -> bool {
    let mut probe = Decoder::new(true);
    probe.block.extend_from_slice(line);
    let mut scratch = Zeroizing::new(Vec::new());
    let ended = probe.end_block(&mut scratch);
    if probe.failed {
        probe.produced > 0
    } else {
        !(ended && probe.symbols == 0)
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::{Decoder, Encoder};

    fn encode(data: &[u8], one_line: bool) -> String {
        let mut encoder = Encoder::new(one_line);
        let mut out = Vec::new();
        for piece in data.chunks(5) {
            encoder.update(piece, &mut out);
        }
        encoder.finish(&mut out);
        String::from_utf8(out).unwrap_or_default()
    }

    fn decode(text: &[u8], one_line: bool) -> Vec<u8> {
        let mut decoder = Decoder::new(one_line);
        let mut out = Zeroizing::new(Vec::new());
        for piece in text.chunks(7) {
            decoder.update(piece, &mut out);
        }
        decoder.finish(&mut out);
        out.to_vec()
    }

    #[test]
    fn lines_hold_64_symbols_and_end_with_a_newline() {
        let data = [0u8; 50];
        let text = encode(&data, false);
        assert_eq!(text, format!("{}\nAAA=\n", "A".repeat(64)));
        assert_eq!(encode(&data, true), format!("{}=", "A".repeat(67)));
        assert_eq!(encode(b"", false), "");
        assert_eq!(encode(&[0u8; 48], false), format!("{}\n", "A".repeat(64)));
        assert_eq!(encode(b"hello world\n", false), "aGVsbG8gd29ybGQK\n");
        assert_eq!(encode(b"hello", true), "aGVsbG8=");
    }

    /// Each pair is what the oracle decodes from the input.
    #[test]
    fn decoding_follows_the_oracle() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"aGVsbG8g\nd29ybGQK\n", b"hello world\n"),
            (b"aGVsbG8gd29ybGQK", b""),
            (b"aGVsbG8g\nd29ybGQK", b"hello world\n"),
            (b"\n\naGVsbG8g\n", b"hello "),
            (b"  aGVsbG8g\n", b"hello "),
            (b"aGVs\nbG8g\n!!!!\nd29y\n", b""),
            (b"aGVsbG8g\n-\nd29y\n", b"hello "),
            (b"aGVsbG8g\n=\nd29y\n", b""),
            (b"aGVsbG8=\n", b"hello"),
            (b"aGVsbA==\nbG8g\n", b""),
            (b"aGVsbG8\n", b""),
            (b"-----BEGIN X-----\naGVsbG8g\n-----END X-----\n", b"hello "),
            (b"abc def\naGVsbG8g\n", b""),
            (b"hello world!\naGVsbG8g\n", b"hello "),
            (b"aG=s\naGVsbG8g\n", b"hello "),
            (b"a===\naGVsbG8g\n", b"hello "),
            (b"aGVs-\naGVsbG8g\n", b"hel"),
            (b"aGV-\naGVsbG8g\n", b"hello "),
            (b"aGVzz=\naGVsbG8g\n", b""),
            (b"\n-----BEGIN X-----\naGVsbG8g\n", b""),
            (b"!\n\n\n!\naGVsbG8g\n", b""),
            (
                b"QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ.\naGVsbG8g\n",
                b"hello ",
            ),
            (
                b"QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ.\naGVsbG8g\n",
                b"",
            ),
        ];
        for (text, plain) in cases {
            assert_eq!(
                decode(text, false),
                plain.to_vec(),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
        assert_eq!(decode(b"aGVsbG8gd29ybGQK", true), b"hello world\n");
    }

    /// 87 symbols on one line decode 64 of them; the rest, not whole
    /// groups, are dropped at the end.
    #[test]
    fn a_trailing_partial_run_is_dropped_in_chunks() {
        let text = format!("{}QUF\n", "QUFB".repeat(21));
        assert_eq!(decode(text.as_bytes(), false).len(), 48);
    }
}
