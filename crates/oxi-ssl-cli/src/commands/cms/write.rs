//! Writing what `-sign` and `-encrypt` make, in the output format, and
//! reading the content they take in pieces for `-stream`.

use std::borrow::Cow;
use std::io::{Read, Write};

use oxi_ssl::cms::{ContentInfo, Error as CmsError};

use super::load::{Input, READ};
use super::sink::Sink;
use super::{Request, Stop, envelope, open_output, smime_type};
use crate::Io;
use crate::commands::strerror;
use crate::keys::file::Output;
use crate::mime;
use crate::opts::MailFormat;

/// How many bytes of content one segment of a streamed message holds:
/// the oracle reads 4,096 at a time.
pub const SEGMENT: usize = 4096;

/// A message going to the output in the output format: DER as it is, PEM
/// between its lines, S/MIME as one `pkcs7-mime` part, or text written as
/// it is (a `multipart/signed` message). Under `-noout` the output is
/// opened and nothing is written to it, as the oracle does.
pub struct MessageOut<'a> {
    sink: Sink<'a>,
    encoded: bool,
    tail: Vec<u8>,
    quiet: bool,
}

impl<'a> MessageOut<'a> {
    /// Opens the output for a message of `smime_type` in `-outform`.
    pub fn open(
        request: &Request<'a>,
        smime_type: Option<&str>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<Self, Stop> {
        let output = Self::output(request, stderr)?;
        Self::open_on(output, request, smime_type, stdout, stderr)
    }

    /// As [`MessageOut::open`], on `output`, opened already.
    pub fn open_on(
        output: Output<'a>,
        request: &Request<'a>,
        smime_type: Option<&str>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<Self, Stop> {
        let label = request.flavor.label();
        let (head, tail, encoded) = match request.outform {
            MailFormat::Der => (Vec::new(), Vec::new(), false),
            MailFormat::Pem => (
                format!("-----BEGIN {label}-----\n").into_bytes(),
                format!("-----END {label}-----\n").into_bytes(),
                true,
            ),
            MailFormat::Smime => (
                mime::part_head(&envelope(request), request.flavor.types(), smime_type),
                mime::part_tail(&envelope(request)),
                true,
            ),
        };
        let mut out = Self {
            sink: Sink::new(output),
            encoded,
            tail,
            quiet: request.noout,
        };
        out.raw(request, &head, stdout, stderr)?;
        Ok(out)
    }

    /// Opens the output for text written as it is.
    pub fn text(request: &Request<'a>, stderr: &mut dyn Write) -> Result<Self, Stop> {
        Ok(Self {
            sink: Sink::new(Self::output(request, stderr)?),
            encoded: false,
            tail: Vec::new(),
            quiet: request.noout,
        })
    }

    /// Opens `-out`, or standard output.
    fn output(request: &Request<'a>, stderr: &mut dyn Write) -> Result<Output<'a>, Stop> {
        let mut empty: &[u8] = &[];
        let mut io = Io {
            stdin: crate::Stdin::new(&mut empty),
            stdout: &mut std::io::sink(),
            stderr,
        };
        open_output(request, &mut io)
    }

    /// Writes bytes of the message, in base64 for PEM and S/MIME.
    pub fn write(
        &mut self,
        request: &Request<'_>,
        bytes: &[u8],
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<(), Stop> {
        if self.quiet {
            return Ok(());
        }
        let written = if self.encoded {
            self.sink.encoded(bytes, stdout)
        } else {
            self.sink.raw(bytes, stdout)
        };
        written.map_err(|error| self.failed(request, &error, stderr))
    }

    /// Writes text as it is.
    pub fn raw(
        &mut self,
        request: &Request<'_>,
        bytes: &[u8],
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<(), Stop> {
        if self.quiet {
            return Ok(());
        }
        self.sink
            .raw(bytes, stdout)
            .map_err(|error| self.failed(request, &error, stderr))
    }

    /// Writes bytes in base64 whatever the format, as a detached
    /// signature goes in its part.
    pub fn base64(
        &mut self,
        request: &Request<'_>,
        bytes: &[u8],
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<(), Stop> {
        if self.quiet {
            return Ok(());
        }
        let written = self
            .sink
            .encoded(bytes, stdout)
            .and_then(|()| self.sink.end_encoded(stdout));
        written.map_err(|error| self.failed(request, &error, stderr))
    }

    /// Ends the message and writes what waits.
    /// Writes out what is buffered, the headers `open` wrote, and stops
    /// there, as the oracle does when it cannot write the message after
    /// them.
    pub fn flush_headers(
        mut self,
        request: &Request<'_>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<(), Stop> {
        let flushed = self.sink.flush(stdout);
        flushed.map_err(|error| self.failed(request, &error, stderr))
    }

    pub fn close(
        mut self,
        request: &Request<'_>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> Result<(), Stop> {
        if self.quiet {
            return Ok(());
        }
        let tail = std::mem::take(&mut self.tail);
        let written = self
            .sink
            .end_encoded(stdout)
            .and_then(|()| self.sink.raw(&tail, stdout))
            .and_then(|()| self.sink.flush(stdout));
        written.map_err(|error| self.failed(request, &error, stderr))
    }

    fn failed(
        &self,
        request: &Request<'_>,
        error: &std::io::Error,
        stderr: &mut dyn Write,
    ) -> Stop {
        Stop(
            self.sink
                .output()
                .failed(request.flavor.name(), error, stderr),
        )
    }
}

/// Writes the DER message `der` whole, in the output format, or in the
/// form `-stream` writes when `stream`.
pub fn write_der(
    request: &Request<'_>,
    der: &[u8],
    smime_type: Option<&str>,
    stream: bool,
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let bytes: Cow<'_, [u8]> = if stream {
        Cow::Owned(super::stream::indefinite(der))
    } else {
        Cow::Borrowed(der)
    };
    let mut out = MessageOut::open(request, smime_type, io.stdout, io.stderr)?;
    out.write(request, &bytes, io.stdout, io.stderr)?;
    out.close(request, io.stdout, io.stderr)
}

/// Writes the message `message`, made without its content or ciphertext,
/// in DER with `body` put where that goes, as the oracle writes it without
/// `-stream`, to `output`.
pub fn write_framed<'a>(
    output: Output<'a>,
    request: &Request<'a>,
    message: &ContentInfo,
    body: &[u8],
    io: &mut Io<'_>,
) -> Result<(), Stop> {
    let frame = super::stream::attached(message.to_ber(), body.len()).ok_or(Stop(3))?;
    let mut out = MessageOut::open_on(output, request, smime_type(message), io.stdout, io.stderr)?;
    out.write(request, &frame.head, io.stdout, io.stderr)?;
    out.write(request, body, io.stdout, io.stderr)?;
    out.write(request, &frame.tail, io.stdout, io.stderr)?;
    out.close(request, io.stdout, io.stderr)
}

/// Writes one segment of streamed content.
pub fn segment(
    out: &mut MessageOut<'_>,
    request: &Request<'_>,
    bytes: &[u8],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<(), Stop> {
    let mut header = Vec::with_capacity(8);
    super::stream::segment_header(&mut header, bytes.len());
    out.write(request, &header, stdout, stderr)?;
    out.write(request, bytes, stdout, stderr)
}

/// The content to sign or encrypt, from the whole input: in canonical form
/// unless `-binary`, with the `text/plain` header first under `-text`.
pub fn content<'r>(request: &Request<'_>, raw: &'r [u8]) -> Cow<'r, [u8]> {
    if request.binary {
        return Cow::Borrowed(raw);
    }
    let mut content = Vec::new();
    if request.text {
        content.extend_from_slice(mime::TEXT_HEADER);
    }
    content.extend_from_slice(&mime::canonical(raw, request.asciicrlf));
    Cow::Owned(content)
}

/// Reads the content from `input` as [`content`] makes it, handing it to
/// `each` in pieces of [`SEGMENT`] bytes, the last of them shorter, as the
/// oracle reads it for `-stream`.
pub fn content_pieces(
    request: &Request<'_>,
    input: Input<'_>,
    stdin: &mut dyn Read,
    stderr: &mut dyn Write,
    mut each: impl FnMut(&[u8], &mut dyn Write) -> Result<(), Stop>,
) -> Result<(), Stop> {
    let Input {
        mut file,
        first,
        name,
    } = input;
    let reader: &mut dyn Read = match file.as_mut() {
        Some(file) => file,
        None => stdin,
    };
    let mut canonical = (!request.binary).then(|| mime::Canonical::new(request.asciicrlf));
    let mut pending: Vec<u8> = Vec::with_capacity(READ + SEGMENT * 2);
    if canonical.is_some() && request.text {
        pending.extend_from_slice(mime::TEXT_HEADER);
    }
    let mut read = first;
    loop {
        if read.is_empty() {
            break;
        }
        match canonical.as_mut() {
            Some(canonical) => canonical.push(&read, &mut pending),
            None => pending.extend_from_slice(&read),
        }
        let whole = pending.len() - pending.len() % SEGMENT;
        for piece in pending[..whole].chunks(SEGMENT) {
            each(piece, stderr)?;
        }
        pending.drain(..whole);
        read.resize(READ, 0);
        let length = loop {
            match reader.read(&mut read) {
                Ok(length) => break length,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    say!(stderr, "Can't read \"", name, "\", ", strerror(&error));
                    return Err(Stop(2));
                }
            }
        };
        read.truncate(length);
    }
    if let Some(canonical) = canonical {
        canonical.finish(&mut pending);
    }
    for piece in pending.chunks(SEGMENT) {
        each(piece, stderr)?;
    }
    Ok(())
}

/// The line and reason a library failure to make a message gives.
pub fn creation_failed(error: &CmsError, io: &mut Io<'_>) -> Stop {
    say!(io.stderr, "Error creating CMS structure");
    super::cms_reason(io, error);
    Stop(3)
}
