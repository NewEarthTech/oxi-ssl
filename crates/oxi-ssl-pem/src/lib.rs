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
//! [`decode_all_with_headers`] reads the headers too, for the one reader
//! that needs them: a private key under the traditional PEM encryption,
//! whose `Proc-Type` and `DEK-Info` headers name its cipher and IV.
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
    headers: Vec<String>,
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

    /// The RFC 1421 header lines before the blank line that ends them, each
    /// without its line ending and trailing whitespace, such as
    /// `Proc-Type: 4,ENCRYPTED`. Empty for a block with none; only
    /// [`decode_all_with_headers`] returns a block that has any.
    pub fn headers(&self) -> &[String] {
        &self.headers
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

/// Decodes every PEM block in `text`, in order, as [`decode_all`] does,
/// except that a block whose body opens with RFC 1421 header lines and a
/// blank line is read rather than refused: the headers are kept
/// ([`Pem::headers`]), and the base64 after the blank line must hold
/// 64-character lines but the last, as after a blank line right after
/// BEGIN, the one layout OpenSSL reads there.
///
/// ```
/// let text = b"-----BEGIN DATA-----\nProc-Type: 4,ENCRYPTED\n\nAQID\n-----END DATA-----\n";
/// let blocks = oxi_ssl_pem::decode_all_with_headers(text)?;
/// assert_eq!(blocks[0].headers(), ["Proc-Type: 4,ENCRYPTED"]);
/// assert_eq!(blocks[0].contents(), [1, 2, 3]);
/// # Ok::<(), oxi_ssl_pem::Error>(())
/// ```
///
/// # Errors
///
/// The error of the first block that fails, [`Error::Headers`] for header
/// lines with no blank line after them among them.
pub fn decode_all_with_headers(text: &[u8]) -> Result<Vec<Pem>, Error> {
    Blocks(text).map(Block::decode_with_headers).collect()
}

/// Encodes `der` as one PEM block the way OpenSSL writes it: 64 base64
/// symbols per line, LF line endings, and a final newline. The text is
/// zeroized on drop, since `der` is often a private key, and its string is
/// sized once, so no copy is left behind as it grows.
///
/// `label` is written as given, so pass an RFC 7468 label such as
/// `PRIVATE KEY` or `CERTIFICATE`.
///
/// # Panics
///
/// When the text would be longer than `isize::MAX` bytes, as any
/// allocation that large does. On a 32-bit target, a label and contents
/// that fit in memory can together ask for that much.
pub fn encode(label: &str, der: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(encoded_len(label.len(), der.len())));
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

/// The length of the text [`encode`] writes for a label of `label_len`
/// bytes and `der_len` bytes of contents, or `usize::MAX` when that length
/// does not fit in a `usize`, so that the string it sizes cannot be too
/// small.
fn encoded_len(label_len: usize, der_len: usize) -> usize {
    let symbols = der_len.div_ceil(3).saturating_mul(4);
    "-----BEGIN -----\n-----END -----\n"
        .len()
        .saturating_add(label_len.saturating_mul(2))
        .saturating_add(symbols)
        .saturating_add(symbols.div_ceil(64))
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
            headers: Vec::new(),
        })
    }

    fn decode_with_headers(self) -> Result<Pem, Error> {
        let body = self.body?;
        let (headers, rest) = split_headers(body)?;
        let contents = if headers.is_empty() {
            decode_body(body)?
        } else {
            decode_after_headers(rest)?
        };
        Ok(Pem {
            label: String::from(self.label),
            contents,
            headers,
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

/// The header lines a body opens with, when its first line holds a colon,
/// and the body after the blank line that ends them; no headers and the
/// whole body otherwise. A header line is kept without its trailing
/// whitespace, and as UTF-8 with any other byte replaced.
fn split_headers(body: &[u8]) -> Result<(Vec<String>, &[u8]), Error> {
    let mut headers = Vec::new();
    let mut rest = body;
    let opens_with_header = split_line(body).is_some_and(|(first, _)| first.contains(&b':'));
    if !opens_with_header {
        return Ok((headers, body));
    }
    while let Some((line, after)) = split_line(rest) {
        rest = after;
        let line = trim_end(line);
        if line.is_empty() {
            return Ok((headers, rest));
        }
        headers.push(String::from_utf8_lossy(line).into_owned());
    }
    Err(Error::Headers)
}

/// The base64 after the blank line that ends a block's headers, in the
/// layout OpenSSL reads there.
fn decode_after_headers(rest: &[u8]) -> Result<Vec<u8>, Error> {
    let mut lines = rest.split(|&byte| byte == b'\n').map(trim_end);
    lines.next_back();
    if !strict_layout(lines) {
        return Err(Error::InvalidBase64);
    }
    base64::decode(rest)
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

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{encode, encoded_len};

    /// The length of the text, computed in a type wide enough for any
    /// `usize` inputs.
    fn exact_len(label_len: usize, der_len: usize) -> u128 {
        let symbols = (der_len as u128).div_ceil(3) * 4;
        32 + 2 * label_len as u128 + symbols + symbols.div_ceil(64)
    }

    /// The longest contents whose text, under an empty label, fits in a
    /// `usize`.
    fn longest_fitting_der() -> usize {
        let (mut fits, mut wraps) = (0, usize::MAX);
        while wraps - fits > 1 {
            let mid = fits + (wraps - fits) / 2;
            if exact_len(0, mid) <= usize::MAX as u128 {
                fits = mid;
            } else {
                wraps = mid;
            }
        }
        fits
    }

    /// Every 48 bytes of `der` as one 64-character base64 line.
    fn lines(der: &[u8]) -> alloc::string::String {
        let pem = encode("X", der);
        pem.lines()
            .filter(|line| !line.starts_with("-----"))
            .map(|line| alloc::format!("{line}\n"))
            .collect()
    }

    #[test]
    fn headers_are_kept_and_the_base64_after_them_decoded() {
        let der: Vec<u8> = (0..100).collect();
        let text = alloc::format!(
            "-----BEGIN EC PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED \r\n\
             DEK-Info: AES-128-CBC,00\r\n\r\n{}-----END EC PRIVATE KEY-----\n",
            lines(&der)
        );
        let blocks = super::decode_all_with_headers(text.as_bytes()).expect("decodes");
        assert_eq!(
            blocks[0].headers(),
            ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,00"]
        );
        assert_eq!(blocks[0].contents(), der.as_slice());
        assert_eq!(
            super::decode_all(text.as_bytes()).err(),
            Some(super::Error::Headers)
        );
    }

    #[test]
    fn headers_need_a_blank_line_and_full_lines_after_it() {
        let der: Vec<u8> = (0..100).collect();
        let body = lines(&der);
        let no_blank = alloc::format!("-----BEGIN K-----\nA: b\n{body}-----END K-----\n");
        let short = alloc::format!(
            "-----BEGIN K-----\nA: b\n\n{}\n-----END K-----\n",
            body.replace('\n', "")
                .as_bytes()
                .chunks(40)
                .map(|c| core::str::from_utf8(c).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n")
        );
        let plain = alloc::format!("-----BEGIN K-----\n{body}-----END K-----\n");
        let decoded = |text: &str| {
            super::decode_all_with_headers(text.as_bytes())
                .map(|blocks| (blocks[0].headers().len(), blocks[0].contents().to_vec()))
        };
        assert_eq!(decoded(&no_blank), Err(super::Error::Headers));
        assert_eq!(decoded(&short), Err(super::Error::InvalidBase64));
        assert_eq!(decoded(&plain), Ok((0, der)));
    }

    #[test]
    fn encoded_len_is_the_length_encode_writes() {
        for label in ["", "DATA", "PRIVATE KEY"] {
            for der_len in 0..=200 {
                let der: Vec<u8> = (0..der_len).map(|i| i as u8).collect();
                assert_eq!(
                    encoded_len(label.len(), der_len),
                    encode(label, &der).len(),
                    "label {label:?}, {der_len} bytes"
                );
            }
        }
    }

    #[test]
    fn encoded_len_saturates_exactly_where_the_length_passes_usize_max() {
        let max = usize::MAX;
        let longest_label = (max - 32) / 2;
        let longest_der = longest_fitting_der();
        assert_eq!(encoded_len(longest_label, 0), max - 1);
        assert_eq!(encoded_len(longest_label + 1, 0), max);
        assert_eq!(encoded_len(0, longest_der + 1), max);
        let lengths = [
            0,
            1,
            3,
            48,
            49,
            max / 4,
            max / 3,
            longest_label,
            longest_label + 1,
            longest_der - 1,
            longest_der,
            longest_der + 1,
            max / 2,
            max - 1,
            max,
        ];
        for label_len in lengths {
            for der_len in lengths {
                let expected = usize::try_from(exact_len(label_len, der_len)).unwrap_or(max);
                assert_eq!(
                    encoded_len(label_len, der_len),
                    expected,
                    "label {label_len} bytes, {der_len} bytes"
                );
            }
        }
    }
}
