//! RFC 7468 textual encoding, known as PEM.
//!
//! All three readers walk the text block by block on the same rules.
//! [`decode_labeled`] reads the first block with a given label, the way
//! OpenSSL reads a key file: it skips blocks with other labels without
//! decoding them, skips blocks with the label that fail to decode, and
//! returns the first that decodes. [`decode`] reads the first block
//! whatever its label, and [`decode_all`] reads every block.
//!
//! A block runs from its BEGIN line to the next line that starts with five
//! hyphens. When that line is not an END line, the block is broken and the
//! walk goes on from that line, so a BEGIN line inside a broken block starts
//! the next block.
//!
//! The readers accept what OpenSSL accepts where the decoded bytes cannot
//! differ: CRLF line endings, base64 lines of any length, spaces and tabs
//! anywhere in the body, and a missing final newline. A blank line right
//! after BEGIN is accepted in the one layout OpenSSL reads after it: every
//! base64 line 64 characters long but the last, which holds 1 to 64. They
//! refuse what OpenSSL decodes into other bytes or reads as an encrypted
//! legacy key: blank lines inside the body and RFC 1421 headers such as
//! `Proc-Type`. `docs/research/pem-leniency.md` in the repository lists
//! every case and how two OpenSSL releases treat it.
//!
//! [`encode`] writes exactly what OpenSSL writes.
//!
//! Part of the oxi-ssl workspace. Core crates are `no_std` + `alloc`;
//! the default `std` feature enables std-only conveniences.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod base64;
mod error;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, Zeroizing};

pub use error::Error;

/// One PEM block: its label and the bytes its base64 body encodes.
///
/// The contents often hold a private key, so they are zeroized on drop,
/// `Debug` prints only their length, and they are read only through
/// [`Pem::contents`], so no caller can grow them or take them out from
/// under the drop.
pub struct Pem {
    label: String,
    contents: Vec<u8>,
}

impl Pem {
    /// The label between `-----BEGIN ` and `-----`, such as `PRIVATE KEY`.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The decoded body, usually DER.
    pub fn contents(&self) -> &[u8] {
        &self.contents
    }
}

impl Drop for Pem {
    fn drop(&mut self) {
        self.contents.zeroize();
    }
}

impl fmt::Debug for Pem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pem")
            .field("label", &self.label)
            .field("contents", &format_args!("[{} bytes]", self.contents.len()))
            .finish()
    }
}

/// Decodes the first PEM block in `text` whatever its label, as
/// `openssl asn1parse` does.
///
/// ```
/// let text = b"key for the test\n-----BEGIN DATA-----\nAQID\n-----END DATA-----\n";
/// let pem = oxi_ssl_pem::decode(text)?;
/// assert_eq!((pem.label(), pem.contents()), ("DATA", &[1, 2, 3][..]));
/// # Ok::<(), oxi_ssl_pem::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::NoBlock`] when `text` holds no BEGIN line, or the error of the
/// first block.
pub fn decode(text: &[u8]) -> Result<Pem, Error> {
    Blocks(text).next().ok_or(Error::NoBlock)?.decode()
}

/// Decodes the first block in `text` labeled `label` that decodes, as
/// OpenSSL does when it reads a key file. Blocks with other labels are
/// skipped without decoding their bodies, and so are blocks with `label`
/// that fail to decode.
///
/// ```
/// let text = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\
///              -----BEGIN DATA-----\nA*ID\n-----END DATA-----\n\
///              -----BEGIN DATA-----\nBAUG\n-----END DATA-----\n";
/// let pem = oxi_ssl_pem::decode_labeled(text, "DATA")?;
/// assert_eq!(pem.contents(), [4, 5, 6]);
/// # Ok::<(), oxi_ssl_pem::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::NoBlock`] when no block is labeled `label`, or the error of the
/// first block labeled `label` when none of them decodes.
pub fn decode_labeled(text: &[u8], label: &str) -> Result<Pem, Error> {
    let mut first_error = None;
    for block in Blocks(text).filter(|block| block.label == label) {
        match block.decode() {
            Ok(pem) => return Ok(pem),
            Err(err) => {
                first_error.get_or_insert(err);
            }
        }
    }
    Err(first_error.unwrap_or(Error::NoBlock))
}

/// Decodes every PEM block in `text`, in order. Text with no block gives an
/// empty list.
///
/// # Errors
///
/// The error of the first block that fails.
pub fn decode_all(text: &[u8]) -> Result<Vec<Pem>, Error> {
    Blocks(text).map(Block::decode).collect()
}

/// Encodes `der` as one PEM block the way OpenSSL writes it: 64 base64
/// symbols per line, LF line endings, and a final newline. The text is
/// zeroized on drop, since `der` is often a private key, and its string is
/// sized once, so no copy is left behind as it grows.
///
/// `label` is written as given, so pass an RFC 7468 label such as
/// `PRIVATE KEY` or `CERTIFICATE`.
pub fn encode(label: &str, der: &[u8]) -> Zeroizing<String> {
    let symbols = der.len().div_ceil(3) * 4;
    let capacity = 32 + 2 * label.len() + symbols + symbols.div_ceil(64);
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in der.chunks(48) {
        base64::encode_into(line, &mut out);
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// The blocks of a text, found by reading only BEGIN and END lines.
struct Blocks<'a>(&'a [u8]);

/// A block's label, and its body or why its lines do not make a block.
struct Block<'a> {
    label: &'a str,
    body: Result<&'a [u8], Error>,
}

impl Block<'_> {
    fn decode(self) -> Result<Pem, Error> {
        let contents = decode_body(self.body?)?;
        Ok(Pem {
            label: String::from(self.label),
            contents,
        })
    }
}

impl<'a> Iterator for Blocks<'a> {
    type Item = Block<'a>;

    fn next(&mut self) -> Option<Block<'a>> {
        let label = loop {
            let (line, after) = split_line(self.0)?;
            self.0 = after;
            if let Some(label) = begin_label(line) {
                break label;
            }
        };
        let body = self.0;
        while let Some((line, after)) = split_line(self.0) {
            if line.starts_with(b"-----") {
                let (body, _) = body.split_at(body.len() - self.0.len());
                let end = end_label(line);
                if end.is_some() {
                    self.0 = after;
                }
                let body = match end {
                    Some(end) if end == label.as_bytes() => Ok(body),
                    Some(_) => Err(Error::LabelMismatch),
                    None => Err(Error::MissingEnd),
                };
                return Some(Block { label, body });
            }
            self.0 = after;
        }
        Some(Block {
            label,
            body: Err(Error::MissingEnd),
        })
    }
}

/// Splits off the first line, without its line feed.
fn split_line(text: &[u8]) -> Option<(&[u8], &[u8])> {
    if text.is_empty() {
        return None;
    }
    match text.iter().position(|&byte| byte == b'\n') {
        Some(end) => {
            let (line, rest) = text.split_at(end);
            Some((line, rest.get(1..).unwrap_or_default()))
        }
        None => Some((text, &[])),
    }
}

/// `line` less trailing spaces, tabs, and a carriage return.
fn trim_end(line: &[u8]) -> &[u8] {
    let mut trimmed = line;
    while let [rest @ .., b' ' | b'\t' | b'\r'] = trimmed {
        trimmed = rest;
    }
    trimmed
}

/// The label of a `-----BEGIN <label>-----` line. The label is printable
/// ASCII, possibly empty.
fn begin_label(line: &[u8]) -> Option<&str> {
    let label = trim_end(line)
        .strip_prefix(b"-----BEGIN ")?
        .strip_suffix(b"-----")?;
    if !label.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return None;
    }
    core::str::from_utf8(label).ok()
}

/// The label of a `-----END <label>-----` line.
fn end_label(line: &[u8]) -> Option<&[u8]> {
    trim_end(line)
        .strip_prefix(b"-----END ")?
        .strip_suffix(b"-----")
}

/// The length of every base64 line but the last after a blank first line.
const STRICT_LINE: usize = 64;

/// Checks the line structure of a body, then decodes its base64.
///
/// A colon in the first line marks an RFC 1421 header, and only the first
/// line may be blank. After a blank first line, OpenSSL reads only base64
/// lines of exactly 64 characters, trailing whitespace aside, then a last
/// line of 1 to 64, so only that layout is read here too.
fn decode_body(body: &[u8]) -> Result<Vec<u8>, Error> {
    // The body is empty or ends with the line feed before the END line.
    let mut lines = body.split(|&byte| byte == b'\n').map(trim_end);
    lines.next_back();
    if let Some(first) = lines.next() {
        if first.contains(&b':') {
            return Err(Error::Headers);
        }
        let layout = if first.is_empty() {
            strict_layout(lines)
        } else {
            lines.all(|line| !line.is_empty())
        };
        if !layout {
            return Err(Error::InvalidBase64);
        }
    }
    base64::decode(body)
}

/// Whether the lines after a blank first line hold 64 characters each but
/// the last, which holds 1 to 64.
fn strict_layout<'a>(lines: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut seen = false;
    let mut ended = false;
    for line in lines {
        if ended || !(1..=STRICT_LINE).contains(&line.len()) {
            return false;
        }
        ended = line.len() < STRICT_LINE;
        seen = true;
    }
    seen
}
