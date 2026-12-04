//! RFC 7468 textual encoding, known as PEM.
//!
//! [`decode`] and [`decode_all`] read blocks from text, ignoring the text
//! around them. They accept what OpenSSL accepts where the decoded bytes
//! cannot differ: CRLF line endings, base64 lines of any length, spaces and
//! tabs anywhere in the body, one blank line after the BEGIN line, and a
//! missing final newline. They refuse what OpenSSL decodes into other bytes
//! or reads as an encrypted legacy key: blank lines inside the body and
//! RFC 1421 headers such as `Proc-Type`. `docs/research/pem-leniency.md` in
//! the repository lists every case and how two OpenSSL releases treat it.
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

use zeroize::Zeroize;

pub use error::Error;

/// One PEM block: its label and the bytes its base64 body encodes.
///
/// `contents` often hold a private key, so they are zeroized on drop and
/// `Debug` prints only their length.
pub struct Pem {
    /// The label between `-----BEGIN ` and `-----`, such as `PRIVATE KEY`.
    pub label: String,
    /// The decoded body, usually DER.
    pub contents: Vec<u8>,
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

/// Decodes the first PEM block in `text`.
///
/// ```
/// let text = b"key for the test\n-----BEGIN DATA-----\nAQID\n-----END DATA-----\n";
/// let pem = oxi_ssl_pem::decode(text)?;
/// assert_eq!((pem.label.as_str(), &pem.contents[..]), ("DATA", &[1, 2, 3][..]));
/// # Ok::<(), oxi_ssl_pem::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::NoBlock`] when `text` holds no BEGIN line, or the error of the
/// first block.
pub fn decode(text: &[u8]) -> Result<Pem, Error> {
    next_block(text)?.map(|(pem, _)| pem).ok_or(Error::NoBlock)
}

/// Decodes every PEM block in `text`, in order. Text with no block gives an
/// empty list.
///
/// # Errors
///
/// The error of the first block that fails.
pub fn decode_all(text: &[u8]) -> Result<Vec<Pem>, Error> {
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some((pem, after)) = next_block(rest)? {
        blocks.push(pem);
        rest = after;
    }
    Ok(blocks)
}

/// Encodes `der` as one PEM block the way OpenSSL writes it: 64 base64
/// symbols per line, LF line endings, and a final newline.
///
/// `label` is written as given, so pass an RFC 7468 label such as
/// `PRIVATE KEY` or `CERTIFICATE`.
pub fn encode(label: &str, der: &[u8]) -> String {
    let symbols = der.len().div_ceil(3) * 4;
    let capacity = 32 + 2 * label.len() + symbols + symbols.div_ceil(64);
    let mut out = String::with_capacity(capacity);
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

/// Finds and decodes the first block in `text`, and returns it with the text
/// after its END line.
fn next_block(text: &[u8]) -> Result<Option<(Pem, &[u8])>, Error> {
    let mut rest = text;
    let label = loop {
        let Some((line, after)) = split_line(rest) else {
            return Ok(None);
        };
        rest = after;
        if let Some(label) = begin_label(line) {
            break label;
        }
    };
    let body_start = rest;
    loop {
        let (line, after) = split_line(rest).ok_or(Error::MissingEnd)?;
        if line.starts_with(b"-----") {
            check_end(line, label)?;
            let (body, _) = body_start.split_at(body_start.len() - rest.len());
            let contents = decode_body(body)?;
            let pem = Pem {
                label: String::from(label),
                contents,
            };
            return Ok(Some((pem, after)));
        }
        rest = after;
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

fn check_end(line: &[u8], label: &str) -> Result<(), Error> {
    let end = trim_end(line)
        .strip_prefix(b"-----END ")
        .and_then(|rest| rest.strip_suffix(b"-----"));
    match end {
        Some(end) if end == label.as_bytes() => Ok(()),
        Some(_) => Err(Error::LabelMismatch),
        None => Err(Error::MissingEnd),
    }
}

/// Checks the line structure of a body, then decodes its base64. Only the
/// first line may be blank, and a colon in the first line marks an RFC 1421
/// header.
fn decode_body(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut rest = body;
    let mut first = true;
    while let Some((line, after)) = split_line(rest) {
        if first && line.contains(&b':') {
            return Err(Error::Headers);
        }
        let blank = line
            .iter()
            .all(|&byte| matches!(byte, b' ' | b'\t' | b'\r'));
        if blank && !first {
            return Err(Error::InvalidBase64);
        }
        first = false;
        rest = after;
    }
    base64::decode(body)
}
