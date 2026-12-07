//! S/MIME's MIME forms (RFC 8551, and RFC 2311's older `x-pkcs7` types
//! for `smime`), as `openssl cms` and `smime` write and read them.
//!
//! Writing: a detached signature is a `multipart/signed` message whose
//! first part is the content as signed and whose second is the signature
//! in base64; anything else is one `application/pkcs7-mime` part in base64,
//! with an `smime-type` naming SignedData, EnvelopedData,
//! AuthEnvelopedData, CompressedData, or a certs-only SignedData. Headers
//! end their lines in LF, or CRLF with `-crlfeol`; base64 lines always
//! end in LF, 64 symbols to a line.
//!
//! Reading: the header block, then by the `Content-Type` either the two
//! parts of `multipart/signed`, or the base64 body of a `pkcs7-mime` part.
//! Header names, types, and parameter names are matched without regard to
//! case, a line starting with white space continues the one before, and a
//! value may be quoted.
//!
//! Text: the oracle reads text a line at a time into a 1,024-byte buffer,
//! so a line longer than 1,023 bytes comes in pieces, and the line-ending
//! rules apply to each piece as if it were a line ([`canonical`]).

use std::fmt::Write as _;

/// How the oracle reads text: pieces of at most 1,023 bytes that end at a
/// newline or where the buffer fills.
const PIECE: usize = 1023;

/// The pieces of `text` as the oracle's line reader hands them out.
fn pieces(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let window = &rest[..rest.len().min(PIECE)];
        let end = window
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(window.len(), |newline| newline + 1);
        let (piece, tail) = rest.split_at(end);
        rest = tail;
        Some(piece)
    })
}

/// A piece without its line end, and whether it had one: the trailing
/// newline and carriage returns go, and with `ascii`, after a newline,
/// trailing spaces too.
fn strip(piece: &[u8], ascii: bool) -> (&[u8], bool) {
    let mut end = piece.len();
    let mut eol = false;
    while end > 0 {
        match piece[end - 1] {
            b'\n' => eol = true,
            b'\r' => {}
            b' ' if ascii && eol => {}
            _ => break,
        }
        end -= 1;
    }
    (&piece[..end], eol)
}

/// `text` in S/MIME's canonical form, as the oracle signs and encrypts
/// text: every line ends in CRLF. With `ascii` (`-asciicrlf`), trailing
/// spaces go from each line and blank lines from the end.
pub fn canonical(text: &[u8], ascii: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + text.len() / 16);
    let mut canonical = Canonical::new(ascii);
    canonical.push(text, &mut out);
    canonical.finish(&mut out);
    out
}

/// [`canonical`] over text that comes in pieces: the oracle's pieces are
/// cut where a line ends or its buffer fills, whatever the pieces read.
#[derive(Debug)]
pub struct Canonical {
    ascii: bool,
    /// The start of a piece that has not ended yet.
    partial: Vec<u8>,
    /// Blank lines held back under `ascii`, which the end of the text drops.
    blank_lines: usize,
}

impl Canonical {
    /// Canonical text, with `-asciicrlf`'s rules when `ascii`.
    pub fn new(ascii: bool) -> Self {
        Self {
            ascii,
            partial: Vec::new(),
            blank_lines: 0,
        }
    }

    /// Appends to `out` the canonical form of every piece `text` ends.
    pub fn push(&mut self, mut text: &[u8], out: &mut Vec<u8>) {
        while !text.is_empty() {
            let room = PIECE - self.partial.len();
            let window = &text[..text.len().min(room)];
            let end = match window.iter().position(|&byte| byte == b'\n') {
                Some(newline) => newline + 1,
                None if window.len() == room => room,
                None => {
                    self.partial.extend_from_slice(window);
                    return;
                }
            };
            if self.partial.is_empty() {
                self.piece(&text[..end], out);
            } else {
                let mut piece = core::mem::take(&mut self.partial);
                piece.extend_from_slice(&text[..end]);
                self.piece(&piece, out);
                piece.clear();
                self.partial = piece;
            }
            text = &text[end..];
        }
    }

    /// Appends the last piece, which ends with the text.
    pub fn finish(mut self, out: &mut Vec<u8>) {
        if !self.partial.is_empty() {
            let piece = core::mem::take(&mut self.partial);
            self.piece(&piece, out);
        }
    }

    fn piece(&mut self, piece: &[u8], out: &mut Vec<u8>) {
        let (body, eol) = strip(piece, self.ascii);
        if self.ascii && eol && body.is_empty() {
            self.blank_lines += 1;
            return;
        }
        if self.ascii {
            for _ in 0..self.blank_lines {
                out.extend_from_slice(b"\r\n");
            }
            self.blank_lines = 0;
        }
        out.extend_from_slice(body);
        if eol {
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// The header `-text` puts before text it signs or encrypts.
pub const TEXT_HEADER: &[u8] = b"Content-Type: text/plain\r\n\r\n";

/// One MIME header: its name in lower case, its value, and its parameters
/// with their names in lower case.
#[derive(Debug, Default)]
struct Header {
    name: String,
    value: String,
    params: Vec<(String, String)>,
}

impl Header {
    fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(param, _)| param == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A value without the white space and quotes around it.
fn unquote(value: &str) -> String {
    let value = value.trim();
    let value = value.strip_prefix('"').unwrap_or(value);
    value.strip_suffix('"').unwrap_or(value).to_string()
}

/// The parameters in `text`, as the oracle reads them from what follows a
/// header's value and from each line that continues the header: `name=value`
/// pairs, each value ended by a `;` outside quotes, a quoted value taken
/// without its quotes, white space around names and values dropped. A name
/// runs to its `=`, so a `;` before one is part of the name, and a name
/// without `=`, or a quote left open, at the end of the line gives nothing.
fn params(text: &str) -> Vec<(String, String)> {
    enum State {
        Name,
        Value,
        Quoted,
    }
    let mut out = Vec::new();
    let (mut name, mut value) = (String::new(), String::new());
    let mut state = State::Name;
    let mut push = |name: &mut String, value: &mut String| {
        out.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        name.clear();
        value.clear();
    };
    for character in text.chars() {
        match state {
            State::Name if character == '=' => state = State::Value,
            State::Name => name.push(character),
            State::Value => match character {
                '"' => state = State::Quoted,
                ';' => {
                    push(&mut name, &mut value);
                    state = State::Name;
                }
                _ => value.push(character),
            },
            State::Quoted if character == '"' => state = State::Value,
            State::Quoted => value.push(character),
        }
    }
    if let State::Value = state {
        push(&mut name, &mut value);
    }
    out
}

/// A header line: its name before the `:`, its value up to the first `;`
/// outside quotes, and the parameters after it.
fn header(line: &str) -> Option<Header> {
    let (name, rest) = line.split_once(':')?;
    let mut quoted = false;
    let end = rest
        .char_indices()
        .find(|&(_, character)| {
            if character == '"' {
                quoted = !quoted;
            }
            character == ';' && !quoted
        })
        .map_or(rest.len(), |(at, _)| at);
    let params = rest.get(end + 1..).map(params).unwrap_or_default();
    Some(Header {
        name: name.trim().to_ascii_lowercase(),
        value: unquote(&rest[..end]),
        params,
    })
}

/// The headers at the start of `text` and the offset of the body after the
/// empty line that ends them, or the end of `text` when no line does. A
/// line that starts with white space continues the header before it with
/// more parameters, never with more of its value; a line of white space
/// alone is such a line, not the end of the headers. A line without a `:`
/// is no header.
fn headers(text: &[u8]) -> (Vec<Header>, usize) {
    let mut headers: Vec<Header> = Vec::new();
    let mut continues = false;
    let mut offset = 0;
    for piece in pieces(text) {
        offset += piece.len();
        let (line, _) = strip(piece, false);
        if line.is_empty() {
            break;
        }
        let line = String::from_utf8_lossy(line);
        if continues && line.starts_with([' ', '\t']) {
            if let Some(last) = headers.last_mut() {
                last.params.extend(params(&line));
            }
            continue;
        }
        match header(&line) {
            Some(header) => {
                headers.push(header);
                continues = true;
            }
            None => continues = false,
        }
    }
    (headers, offset)
}

/// The first `Content-Type` header, unless its value is empty, which the
/// oracle takes as no type at all.
fn content_type(headers: &[Header]) -> Option<&Header> {
    headers
        .iter()
        .find(|header| header.name == "content-type")
        .filter(|header| !header.value.is_empty())
}

/// Why a MIME message did not read, in the oracle's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// No `Content-Type` header.
    NoContentType,
    /// `multipart/signed` without a boundary.
    NoBoundary,
    /// `multipart/signed` without two parts.
    MultipartBody,
    /// The signature part has no `Content-Type`.
    NoSignatureType,
    /// A type that holds no PKCS #7 or CMS message.
    InvalidType,
    /// The signature part's type is not a signature's.
    InvalidSignatureType,
    /// The base64 does not decode.
    Base64,
}

impl ReadError {
    /// The reason the oracle's error stack gives.
    pub fn reason(self) -> &'static str {
        match self {
            Self::NoContentType => "no content type",
            Self::NoBoundary => "no multipart boundary",
            Self::MultipartBody => "no multipart body failure",
            Self::NoSignatureType => "no sig content type",
            Self::InvalidType => "invalid mime type",
            Self::InvalidSignatureType => "sig invalid mime type",
            Self::Base64 => "decode error",
        }
    }
}

/// What an S/MIME message holds.
#[derive(Debug)]
pub struct Read {
    /// The message, BER, from its base64.
    pub message: Vec<u8>,
    /// The first part of a `multipart/signed` message: the content, its
    /// lines ending in CRLF.
    pub content: Option<Vec<u8>>,
}

fn is_signature_type(value: &str) -> bool {
    value.eq_ignore_ascii_case("application/x-pkcs7-signature")
        || value.eq_ignore_ascii_case("application/pkcs7-signature")
}

fn is_mime_type(value: &str) -> bool {
    value.eq_ignore_ascii_case("application/x-pkcs7-mime")
        || value.eq_ignore_ascii_case("application/pkcs7-mime")
}

/// The parts of a `multipart/signed` body: the lines between each
/// `--BOUNDARY` line and the next, each without its line end, joined by
/// CRLF, up to the `--BOUNDARY--` line.
fn parts(body: &[u8], boundary: &[u8]) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    let mut current: Option<Vec<u8>> = None;
    let mut eol = false;
    for piece in pieces(body) {
        if let Some(rest) = piece
            .strip_prefix(b"--")
            .and_then(|rest| rest.strip_prefix(boundary))
        {
            if let Some(part) = current.take() {
                parts.push(part);
            }
            if rest.starts_with(b"--") {
                return parts;
            }
            current = Some(Vec::new());
            eol = false;
            continue;
        }
        let Some(part) = current.as_mut() else {
            continue;
        };
        let (line, ends) = strip(piece, false);
        if eol {
            part.extend_from_slice(b"\r\n");
        }
        part.extend_from_slice(line);
        eol = ends;
    }
    if let Some(part) = current {
        parts.push(part);
    }
    parts
}

/// Base64 as the oracle's decoder takes it (EVP_DecodeUpdate(3)): spaces,
/// tabs, CRs and LFs anywhere; a `-` where a group of four would start ends
/// it, as a PEM end line does; `=` only to pad the last group, after which
/// nothing but white space or that `-` may come. Any other byte, padding
/// anywhere else, or a last group left short, and nothing decodes.
fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut group = [0u8; 4];
    let mut count = 0;
    let mut padding = 0;
    let mut ended = false;
    for &byte in text {
        let value = match byte {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'-' if count == 0 => return Some(out),
            _ if ended => return None,
            b'=' if count >= 2 => {
                padding += 1;
                0
            }
            _ if padding > 0 => return None,
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        group[count] = value;
        count += 1;
        if count == 4 {
            let word = group
                .iter()
                .fold(0u32, |word, &value| (word << 6) | u32::from(value));
            out.extend_from_slice(&word.to_be_bytes()[1..4 - padding]);
            count = 0;
            ended = padding > 0;
        }
    }
    (count == 0).then_some(out)
}

/// Reads an S/MIME message.
///
/// # Errors
///
/// [`ReadError`] when the headers or the parts are not what S/MIME uses.
pub fn read(text: &[u8]) -> Result<Read, ReadError> {
    let (headers, body) = headers(text);
    let kind = content_type(&headers).ok_or(ReadError::NoContentType)?;
    if kind.value.eq_ignore_ascii_case("multipart/signed") {
        let boundary = kind.param("boundary").ok_or(ReadError::NoBoundary)?;
        let parts = parts(&text[body..], boundary.as_bytes());
        let [content, signature] =
            <[Vec<u8>; 2]>::try_from(parts).map_err(|_| ReadError::MultipartBody)?;
        let (signature_headers, signature_body) = self::headers(&signature);
        let kind = content_type(&signature_headers).ok_or(ReadError::NoSignatureType)?;
        if !is_signature_type(&kind.value) {
            return Err(ReadError::InvalidSignatureType);
        }
        return Ok(Read {
            message: base64(&signature[signature_body..]).ok_or(ReadError::Base64)?,
            content: Some(content),
        });
    }
    if !is_mime_type(&kind.value) {
        return Err(ReadError::InvalidType);
    }
    Ok(Read {
        message: base64(&text[body..]).ok_or(ReadError::Base64)?,
        content: None,
    })
}

/// Why `-text` could not take the text headers off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    /// The content holds no `Content-Type` header ("mime parse error").
    NoHeaders,
    /// The content is of another type ("invalid mime type").
    NotText,
}

/// The content after its MIME headers, which must say `text/plain`, as
/// `-text` takes them off what it verified or decrypted.
///
/// # Errors
///
/// [`TextError`] when they do not.
pub fn strip_text_headers(content: &[u8]) -> Result<&[u8], TextError> {
    let (headers, body) = headers(content);
    let kind = content_type(&headers).ok_or(TextError::NoHeaders)?;
    if !kind.value.eq_ignore_ascii_case("text/plain") {
        return Err(TextError::NotText);
    }
    Ok(&content[body..])
}

/// The old (`smime`) or the RFC 8551 (`cms`) names of S/MIME's types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Types {
    /// `application/x-pkcs7-mime` and `application/x-pkcs7-signature`.
    Pkcs7,
    /// `application/pkcs7-mime` and `application/pkcs7-signature`.
    Cms,
}

impl Types {
    fn prefix(self) -> &'static str {
        match self {
            Self::Pkcs7 => "application/x-pkcs7-",
            Self::Cms => "application/pkcs7-",
        }
    }
}

/// The headers before `MIME-Version`, and the line end of every header.
#[derive(Clone, Copy, Debug, Default)]
pub struct Envelope<'a> {
    /// `-to`.
    pub to: Option<&'a [u8]>,
    /// `-from`.
    pub from: Option<&'a [u8]>,
    /// `-subject`.
    pub subject: Option<&'a [u8]>,
    /// `-crlfeol`: headers end in CRLF.
    pub crlf: bool,
}

impl Envelope<'_> {
    fn eol(&self) -> &'static [u8] {
        if self.crlf { b"\r\n" } else { b"\n" }
    }

    fn line(&self, out: &mut Vec<u8>, parts: &[&[u8]]) {
        for part in parts {
            out.extend_from_slice(part);
        }
        out.extend_from_slice(self.eol());
    }

    fn start(&self, out: &mut Vec<u8>) {
        for (name, value) in [
            (&b"To: "[..], self.to),
            (b"From: ", self.from),
            (b"Subject: ", self.subject),
        ] {
            if let Some(value) = value {
                self.line(out, &[name, value]);
            }
        }
        self.line(out, &[b"MIME-Version: 1.0"]);
    }
}

/// `der` in base64, 64 symbols a line, each line ending in LF.
pub fn base64_lines(der: &[u8]) -> Vec<u8> {
    const SYMBOLS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = Vec::with_capacity(der.len() * 4 / 3 + 4);
    for chunk in der.chunks(3) {
        let bytes = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let group = (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]);
        for index in 0..4 {
            if index <= chunk.len() {
                text.push(SYMBOLS[((group >> (18 - 6 * index)) & 63) as usize]);
            } else {
                text.push(b'=');
            }
        }
    }
    let mut out = Vec::with_capacity(text.len() + text.len() / 64 + 1);
    for line in text.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out
}

/// What comes before the base64 of a `pkcs7-mime` part, as `-outform
/// SMIME` writes every message but a detached signature. `smime_type` is
/// the parameter's value, if any.
pub fn part_head(envelope: &Envelope<'_>, types: Types, smime_type: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    envelope.start(&mut out);
    envelope.line(
        &mut out,
        &[b"Content-Disposition: attachment; filename=\"smime.p7m\""],
    );
    let mut kind = format!("Content-Type: {}mime;", types.prefix());
    if let Some(smime_type) = smime_type {
        let _ = write!(kind, " smime-type={smime_type};");
    }
    kind.push_str(" name=\"smime.p7m\"");
    envelope.line(&mut out, &[kind.as_bytes()]);
    envelope.line(&mut out, &[b"Content-Transfer-Encoding: base64"]);
    envelope.line(&mut out, &[]);
    out
}

/// What comes after the base64 of a part.
pub fn part_tail(envelope: &Envelope<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    envelope.line(&mut out, &[]);
    out
}

/// One `pkcs7-mime` part holding `der`.
pub fn write_part(
    envelope: &Envelope<'_>,
    types: Types,
    smime_type: Option<&str>,
    der: &[u8],
) -> Vec<u8> {
    let mut out = part_head(envelope, types, smime_type);
    out.extend_from_slice(&base64_lines(der));
    out.extend_from_slice(&part_tail(envelope));
    out
}

/// A `multipart/signed` message's three pieces of text around the content
/// as signed and the base64 of the detached signature: the headers and
/// the first boundary, the content's end, the second boundary and the
/// signature's headers, and the signature's end and the last boundary.
/// `micalg` names the digests.
pub fn signed_parts(
    envelope: &Envelope<'_>,
    types: Types,
    micalg: &str,
    boundary: &str,
) -> [Vec<u8>; 3] {
    let prefix = types.prefix();
    let dashes = format!("------{boundary}");
    let mut head = Vec::new();
    envelope.start(&mut head);
    let kind = format!(
        "Content-Type: multipart/signed; protocol=\"{prefix}signature\"; micalg=\"{micalg}\"; boundary=\"----{boundary}\""
    );
    envelope.line(&mut head, &[kind.as_bytes()]);
    envelope.line(&mut head, &[]);
    envelope.line(&mut head, &[b"This is an S/MIME signed message"]);
    envelope.line(&mut head, &[]);
    envelope.line(&mut head, &[dashes.as_bytes()]);
    let mut middle = Vec::new();
    envelope.line(&mut middle, &[]);
    envelope.line(&mut middle, &[dashes.as_bytes()]);
    let kind = format!("Content-Type: {prefix}signature; name=\"smime.p7s\"");
    envelope.line(&mut middle, &[kind.as_bytes()]);
    envelope.line(&mut middle, &[b"Content-Transfer-Encoding: base64"]);
    envelope.line(
        &mut middle,
        &[b"Content-Disposition: attachment; filename=\"smime.p7s\""],
    );
    envelope.line(&mut middle, &[]);
    let mut end = Vec::new();
    envelope.line(&mut end, &[]);
    envelope.line(&mut end, &[dashes.as_bytes(), b"--"]);
    envelope.line(&mut end, &[]);
    [head, middle, end]
}

/// A `multipart/signed` message: `content` as signed, then the detached
/// signature `der`, between lines of `boundary`.
pub fn write_signed(
    envelope: &Envelope<'_>,
    types: Types,
    micalg: &str,
    boundary: &str,
    content: &[u8],
    der: &[u8],
) -> Vec<u8> {
    let [head, middle, end] = signed_parts(envelope, types, micalg, boundary);
    let mut out = head;
    out.extend_from_slice(content);
    out.extend_from_slice(&middle);
    out.extend_from_slice(&base64_lines(der));
    out.extend_from_slice(&end);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        Envelope, ReadError, TextError, Types, base64, canonical, read, strip_text_headers,
    };

    #[test]
    fn canonical_text_ends_lines_in_crlf() {
        assert_eq!(
            canonical(b"a b \r\r\nb\rc\n\nd", false),
            b"a b \r\nb\rc\r\n\r\nd"
        );
        assert_eq!(canonical(b"a\r", false), b"a");
        assert_eq!(canonical(b"x\r \n", false), b"x\r \r\n");
    }

    #[test]
    fn canonical_text_in_pieces_is_the_whole_text_canonical() {
        let mut text = Vec::new();
        for line in 0..60u32 {
            let length = (line * 97) % 2600;
            text.extend((0..length).map(|at| b"ab \r"[(at % 4) as usize]));
            text.extend_from_slice(if line % 3 == 0 { b"\r\n" } else { b"\n" });
            if line % 7 == 0 {
                text.extend_from_slice(b"  \n\n");
            }
        }
        text.extend_from_slice(b"tail \r");
        for ascii in [false, true] {
            // The oracle's pieces, one at a time, as `canonical` read them
            // before it took text in pieces.
            let mut whole = Vec::new();
            let mut blank_lines = 0;
            for piece in super::pieces(&text) {
                let (body, eol) = super::strip(piece, ascii);
                if ascii && eol && body.is_empty() {
                    blank_lines += 1;
                    continue;
                }
                for _ in 0..std::mem::take(&mut blank_lines) {
                    whole.extend_from_slice(b"\r\n");
                }
                whole.extend_from_slice(body);
                if eol {
                    whole.extend_from_slice(b"\r\n");
                }
            }
            assert_eq!(canonical(&text, ascii), whole);
            for size in [1, 2, 1022, 1023, 1024, 4096, 65536] {
                let mut out = Vec::new();
                let mut pieces = super::Canonical::new(ascii);
                for piece in text.chunks(size) {
                    pieces.push(piece, &mut out);
                }
                pieces.finish(&mut out);
                assert_eq!(out, whole, "pieces of {size}, ascii {ascii}");
            }
        }
    }

    #[test]
    fn ascii_crlf_drops_trailing_spaces_and_blank_lines() {
        assert_eq!(canonical(b"x  \n  \ny \t\n\n", true), b"x\r\n\r\ny \t\r\n");
        assert_eq!(canonical(b"x \r", true), b"x ");
        assert_eq!(canonical(b"\n\n", true), b"");
    }

    #[test]
    fn a_long_line_is_read_in_pieces_of_1023_bytes() {
        let mut line = vec![b'x'; 1022];
        line.extend_from_slice(b"\ryy\n");
        let mut expected = vec![b'x'; 1022];
        expected.extend_from_slice(b"yy\r\n");
        assert_eq!(canonical(&line, false), expected);
    }

    #[test]
    fn a_signed_message_reads_back_its_parts() {
        let envelope = Envelope::default();
        let text = super::write_signed(
            &envelope,
            Types::Cms,
            "sha-256",
            "AB",
            b"hi\r\n",
            b"\x30\x00",
        );
        let read = read(&text).ok();
        assert_eq!(
            read.map(|read| (read.message, read.content)),
            Some((b"\x30\x00".to_vec(), Some(b"hi\r\n".to_vec())))
        );
    }

    #[test]
    fn a_part_reads_back_its_message() {
        let envelope = Envelope {
            crlf: true,
            ..Envelope::default()
        };
        let text = super::write_part(&envelope, Types::Pkcs7, Some("signed-data"), &[1, 2, 3, 4]);
        assert_eq!(read(&text).map(|read| read.message), Ok(vec![1, 2, 3, 4]));
    }

    #[test]
    fn other_types_and_missing_headers_are_refused() {
        assert_eq!(read(b"hello\n").err(), Some(ReadError::NoContentType));
        assert_eq!(
            read(b"Content-Type: text/plain\n\nx").err(),
            Some(ReadError::InvalidType)
        );
        assert_eq!(
            read(b"Content-Type: multipart/signed\n\nx").err(),
            Some(ReadError::NoBoundary)
        );
    }

    #[test]
    fn base64_skips_white_space_and_fails_on_other_bytes() {
        assert_eq!(base64(b" AQID\n BA==\n"), Some(vec![1, 2, 3, 4]));
        assert_eq!(base64(b"AQID\r\n\tBAU=\n"), Some(vec![1, 2, 3, 4, 5]));
        assert_eq!(base64(b"AQID-BA=="), Some(vec![1, 2, 3]));
        assert_eq!(base64(b"AQID\n-----END\n"), Some(vec![1, 2, 3]));
        assert_eq!(base64(b"BA==\n-x"), Some(vec![4]));
        for bad in [
            &b"AQID\n=garbage\n"[..],
            b"AQID==",
            b"AQIDZZ",
            b"AQ-ID",
            b"AQID.",
            b"AQ\x0bID",
            b"ab=c",
            b"A===",
            b"BA==BA==",
            b"BA==\ngarbage",
        ] {
            assert_eq!(base64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn folded_lines_carry_parameters_and_never_the_value() {
        let (headers, _) = super::headers(
            b"Content-Type: multipart/signed\n boundary=\"b\"\n\tmicalg = sha-256 ;x=\"a;b\"\n\n",
        );
        let kind = super::content_type(&headers).expect("a type");
        assert_eq!(kind.value, "multipart/signed");
        assert_eq!(kind.param("boundary"), Some("b"));
        assert_eq!(kind.param("micalg"), Some("sha-256"));
        assert_eq!(kind.param("x"), Some("a;b"));
        let (headers, _) = super::headers(b"Content-Type: application/pkcs7-mime\n x\n\n");
        assert_eq!(
            super::content_type(&headers).map(|kind| kind.value.as_str()),
            Some("application/pkcs7-mime")
        );
        for folded in [
            &b"Content-Type:\n application/pkcs7-mime\n\n"[..],
            b"Content-Type: ;application/pkcs7-mime\n\n",
            b"Content-Type: \nContent-Type: application/pkcs7-mime\n\n",
        ] {
            assert!(
                super::content_type(&super::headers(folded).0).is_none(),
                "{folded:?}"
            );
        }
        for unnamed in [
            &b"Content-Type: multipart/signed\n ; boundary=b\n\n"[..],
            b"Content-Type: multipart/signed; ;boundary=b\n\n",
            b"Content-Type: multipart/signed; boundary\n =b\n\n",
            b"Content-Type: multipart/signed; boundary=\"b\n \"\n\n",
        ] {
            let (headers, _) = super::headers(unnamed);
            assert_eq!(
                super::content_type(&headers).and_then(|kind| kind.param("boundary")),
                None,
                "{unnamed:?}"
            );
        }
    }

    #[test]
    fn only_an_empty_line_ends_the_headers() {
        assert_eq!(super::headers(b"A: b\n \nC: d\n\nbody").1, 13);
        assert_eq!(super::headers(b"A: b\n\t\n").1, 7);
        assert_eq!(super::headers(b"A: b\r\n\r\nbody").1, 8);
        let (headers, _) = super::headers(b"X: y\n \nContent-Type: text/plain\n\n");
        assert!(super::content_type(&headers).is_some());
    }

    #[test]
    fn text_headers_must_say_text_plain() {
        assert_eq!(
            strip_text_headers(b"content-type: TEXT/PLAIN; charset=x\nX: y\n\nhi\n"),
            Ok(&b"hi\n"[..])
        );
        assert_eq!(
            strip_text_headers(b"Content-Type: text/html\n\nhi\n"),
            Err(TextError::NotText)
        );
        assert_eq!(strip_text_headers(b"hi\n"), Err(TextError::NoHeaders));
    }
}
