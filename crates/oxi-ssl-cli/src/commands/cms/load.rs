//! Reading what `cms` and `smime` take: certificates, keys, the input, a
//! detached content file, and the configuration file, each with the
//! oracle's message when it does not read.

use std::io::Read as _;

use oxi_ssl::cms::{ContentInfo, Limits};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::x509::Certificate;

use super::{Flavor, Request, Stop};
use crate::Io;
use crate::commands::strerror;
use crate::config::{Config, ConfigError};
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{KeySource, Reported};
use crate::keys::pass;
use crate::opts;
use crate::stream::MAX_INPUT;
use crate::verification::{is_pem, read_file};

/// What the operation loaded before it runs.
#[derive(Default)]
pub struct Inputs {
    /// The recipient certificates given as parameters.
    pub recipients: Vec<Certificate>,
    /// `-certfile`'s certificates.
    pub extra: Vec<Certificate>,
    /// `-recip`'s certificate when decrypting.
    pub recip: Option<Certificate>,
    /// The private key that decrypts.
    pub key: Option<PrivateKey>,
    /// `-originator`'s certificate.
    pub originator: Option<Certificate>,
    /// `-sign_receipt`'s signer and its key.
    pub receipt_signer: Option<(Certificate, PrivateKey)>,
    /// `-digest`'s bytes.
    pub digest: Option<Vec<u8>>,
}

/// A loaded certificate file failed, and the message is out.
pub struct Loaded;

/// Every certificate in a file's bytes: its PEM blocks, or one DER
/// certificate.
fn certificates_in(bytes: &[u8]) -> Vec<Certificate> {
    if is_pem(bytes) {
        Certificate::from_pem_all(bytes).unwrap_or_default()
    } else {
        Certificate::from_der(bytes)
            .map(|certificate| vec![certificate])
            .unwrap_or_default()
    }
}

/// Every certificate in `file`, named `what` in the messages.
pub fn certificates(file: &[u8], what: &str, io: &mut Io<'_>) -> Result<Vec<Certificate>, Loaded> {
    let bytes = read_file(&opts::path(file), file, what, io).map_err(|_| Loaded)?;
    let found = certificates_in(&bytes);
    if found.is_empty() {
        say!(io.stderr, "Could not find or decode ", what, " from ", file);
        return Err(Loaded);
    }
    Ok(found)
}

/// The first certificate on stdin, named `what` in the message, as the
/// oracle reads a certificate file it was given no name for: up to
/// [`MAX_INPUT`] bytes, which no certificate comes near.
pub fn stdin_certificate(what: &str, io: &mut Io<'_>) -> Result<Certificate, Loaded> {
    let mut bytes = Vec::new();
    let _ = (&mut io.stdin).take(MAX_INPUT).read_to_end(&mut bytes);
    let mut found = certificates_in(&bytes);
    if found.is_empty() {
        say!(
            io.stderr,
            "Could not find or decode ",
            what,
            " from <stdin>"
        );
        return Err(Loaded);
    }
    Ok(found.swap_remove(0))
}

/// Every certificate `-certfile` gives, as the oracle reads that file:
/// each PEM block on its own, a block that does not decode skipped, and
/// the file refused only when no certificate decodes.
pub fn extra_certificates(file: &[u8], io: &mut Io<'_>) -> Result<Vec<Certificate>, Loaded> {
    let what = "extra certificates";
    let bytes = read_file(&opts::path(file), file, what, io).map_err(|_| Loaded)?;
    let found = if is_pem(&bytes) {
        let starts: Vec<usize> = bytes
            .windows(BEGIN.len())
            .enumerate()
            .filter(|(_, window)| *window == BEGIN)
            .map(|(at, _)| at)
            .collect();
        starts
            .iter()
            .zip(starts.iter().skip(1).chain([&bytes.len()]))
            .filter_map(|(&start, &end)| Certificate::from_pem_all(&bytes[start..end]).ok())
            .flatten()
            .collect()
    } else {
        certificates_in(&bytes)
    };
    if found.is_empty() {
        say!(io.stderr, "Could not find or decode ", what, " from ", file);
        return Err(Loaded);
    }
    Ok(found)
}

/// Where a PEM block starts.
const BEGIN: &[u8] = b"-----BEGIN ";

/// The first certificate in `file`, named `what` in the messages.
pub fn certificate(file: &[u8], what: &str, io: &mut Io<'_>) -> Result<Certificate, Loaded> {
    certificates(file, what, io).map(|mut found| found.swap_remove(0))
}

/// The `-passin` passphrase, if any, or the exit code after the oracle's
/// message.
fn passphrase(request: &Request<'_>, io: &mut Io<'_>) -> Result<Option<pass::Passphrase>, Stop> {
    let passphrases = pass::fetch(
        request.flavor.name(),
        request.passin,
        None,
        pass::PASSWORD_FAILURE,
        io,
    )
    .map_err(|_| Stop(2))?;
    Ok(passphrases.input)
}

/// A private key, which the oracle names "signing key" in its messages
/// whatever the operation.
pub fn private_key(
    request: &Request<'_>,
    file: &[u8],
    io: &mut Io<'_>,
) -> Result<PrivateKey, Stop> {
    let passphrase = passphrase(request, io)?;
    let source = KeySource {
        path: Some(file),
        format: request.keyform,
        description: Some("signing key"),
        passphrase: passphrase.as_deref().map(Vec::as_slice),
    };
    source
        .private_key(&KeyCodecs::default(), io)
        .map_err(|Reported| Stop(2))
}

/// A signer's private key.
pub fn signing_key(
    request: &Request<'_>,
    file: &[u8],
    io: &mut Io<'_>,
) -> Result<PrivateKey, Stop> {
    private_key(request, file, io)
}

/// The bytes of `-in`, or stdin, as [`read_whole`] reads them; one longer
/// than it reads is refused: `Can't open "F" for reading, File too large`.
pub fn read_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    read_message_input(path, io)?.ok_or_else(|| {
        let name = path.filter(|name| *name != b"-").unwrap_or(b"stdin");
        say!(
            io.stderr,
            "Can't open \"",
            name,
            "\" for reading, File too large"
        );
        Stop(2)
    })
}

/// The bytes of `-in`, or stdin, as [`read_whole`] reads them, or `None`
/// for one longer than it reads, which a caller reports as a message that
/// does not read. A read error ends stdin, as it ends the oracle's.
pub fn read_message_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Option<Vec<u8>>, Stop> {
    let name = match path {
        None | Some(b"-") => {
            let mut bytes = Vec::new();
            let _ = (&mut io.stdin).take(MAX_INPUT + 1).read_to_end(&mut bytes);
            return Ok(within_limit(bytes));
        }
        Some(name) => name,
    };
    std::fs::File::open(opts::path(name))
        .and_then(read_whole)
        .map_err(|error| {
            say!(
                io.stderr,
                "Can't open \"",
                name,
                "\" for reading, ",
                strerror(&error)
            );
            Stop(2)
        })
}

/// Everything `file` holds: a regular file whole, as its length bounds it,
/// and anything else, a pipe or a device such as `/dev/zero`, which may
/// never end, up to [`MAX_INPUT`] bytes, or `None` past that, where the
/// oracle reads on for as long as the input lasts.
fn read_whole(mut file: std::fs::File) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    if file.metadata()?.is_file() {
        file.read_to_end(&mut bytes)?;
        return Ok(Some(bytes));
    }
    file.take(MAX_INPUT + 1).read_to_end(&mut bytes)?;
    Ok(within_limit(bytes))
}

/// `bytes`, or `None` when they are more than [`MAX_INPUT`].
fn within_limit(bytes: Vec<u8>) -> Option<Vec<u8>> {
    u64::try_from(bytes.len())
        .is_ok_and(|len| len <= MAX_INPUT)
        .then_some(bytes)
}

/// The input, open for reading in pieces, and what the first read gave.
pub struct Input<'r> {
    /// The file, or `None` for stdin, which stays in [`Io`].
    pub file: Option<std::fs::File>,
    /// What the first read gave: a read that fails at once, as reading a
    /// folder does, fails here with the message [`read_input`] gives.
    pub first: Vec<u8>,
    /// The name the input was given, for the message a later failure
    /// gives.
    pub name: &'r [u8],
}

/// How many bytes a read of the input asks for.
pub const READ: usize = 1 << 16;

/// Opens `-in`, or stdin, to read in pieces.
pub fn open_input<'r>(path: Option<&'r [u8]>, io: &mut Io<'_>) -> Result<Input<'r>, Stop> {
    let failed = |io: &mut Io<'_>, name: &[u8], error: &std::io::Error| {
        say!(
            io.stderr,
            "Can't open \"",
            name,
            "\" for reading, ",
            strerror(error)
        );
        Stop(2)
    };
    let (mut file, name): (Option<std::fs::File>, &[u8]) = match path {
        None | Some(b"-") => (None, b"stdin"),
        Some(name) => match std::fs::File::open(opts::path(name)) {
            Ok(file) => (Some(file), name),
            Err(error) => return Err(failed(io, name, &error)),
        },
    };
    let mut first = vec![0; READ];
    let length = loop {
        let read = match file.as_mut() {
            Some(file) => file.read(&mut first),
            None => io.stdin.read(&mut first),
        };
        match read {
            Ok(length) => break length,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            // read_input takes what stdin gave before an error too.
            Err(_) if file.is_none() => break 0,
            Err(error) => return Err(failed(io, name, &error)),
        }
    };
    first.truncate(length);
    Ok(Input { file, first, name })
}

/// `-content`'s bytes, as [`read_whole`] reads them: one that does not
/// read, or is longer than it reads, gives `Can't read content file F`.
pub fn content_file(file: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, Stop> {
    match std::fs::File::open(opts::path(file)).and_then(read_whole) {
        Ok(Some(bytes)) => Ok(bytes),
        _ => {
            say!(io.stderr, "Can't read content file ", file);
            Err(Stop(2))
        }
    }
}

/// The message the first element of `bytes` holds: the oracle reads one
/// element and ignores what follows it. The input is in memory already, so
/// its length is the only bound on it; the library's bounds on nesting and
/// on counts stay.
pub fn first_message(mut bytes: Vec<u8>) -> Result<ContentInfo, oxi_ssl::cms::Error> {
    let limits = Limits::default().with_max_len(bytes.len());
    match element_length(&bytes) {
        Some(length) if length < bytes.len() => bytes.truncate(length),
        _ => {}
    }
    ContentInfo::from_vec_with(bytes, &limits)
}

/// The length of the first BER element of `bytes`, definite or not.
fn element_length(bytes: &[u8]) -> Option<usize> {
    fn header(bytes: &[u8]) -> Option<(usize, Option<usize>, bool)> {
        let first = *bytes.first()?;
        let constructed = first & 0x20 != 0;
        let mut at = 1;
        if first & 0x1f == 0x1f {
            while bytes.get(at)? & 0x80 != 0 {
                at += 1;
            }
            at += 1;
        }
        let length = *bytes.get(at)?;
        at += 1;
        if length == 0x80 {
            return Some((at, None, constructed));
        }
        if length < 0x80 {
            return Some((at, Some(usize::from(length)), constructed));
        }
        let count = usize::from(length & 0x7f);
        let mut value = 0usize;
        for index in 0..count {
            value = value
                .checked_mul(256)?
                .checked_add(usize::from(*bytes.get(at + index)?))?;
        }
        Some((at + count, Some(value), constructed))
    }
    fn walk(bytes: &[u8], depth: usize) -> Option<usize> {
        if depth > 64 {
            return None;
        }
        let (head, length, constructed) = header(bytes)?;
        match length {
            Some(length) => head.checked_add(length).filter(|end| *end <= bytes.len()),
            None if constructed => {
                let mut at = head;
                loop {
                    if bytes.get(at..at + 2)? == [0, 0] {
                        return Some(at + 2);
                    }
                    at += walk(bytes.get(at..)?, depth + 1)?;
                }
            }
            None => None,
        }
    }
    walk(bytes, 0)
}

/// Loads `-config`, saying so as the oracle does; its settings change
/// nothing here.
pub fn config(flavor: Flavor, file: &[u8], io: &mut Io<'_>) -> Result<(), Stop> {
    say!(io.stderr, "Using configuration from ", file);
    match Config::load(&opts::path(file)) {
        Ok(_) => Ok(()),
        Err(ConfigError::Open(error)) => {
            say!(
                io.stderr,
                "Can't open \"",
                file,
                "\" for reading, ",
                strerror(&error)
            );
            Err(Stop(1))
        }
        Err(ConfigError::Syntax { line, .. }) => {
            say!(
                io.stderr,
                flavor.name(),
                ": Error on line ",
                line.to_string(),
                " of config file \"",
                file,
                "\""
            );
            Err(Stop(1))
        }
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::cms::{Content, ContentInfo, Limits};

    use super::first_message;
    use crate::commands::testing::run;

    /// Input that never ends is read up to 16 MiB, where it was read until
    /// memory ran out: a message is one that does not read, as `/dev/zero`
    /// is to the oracle, and content and data to sign are refused.
    #[cfg(unix)]
    #[test]
    fn endless_input_is_refused() {
        let cms = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("cms");
        let detached = cms.join("sign").join("ED25519").join("detached.der");
        let detached = detached.to_string_lossy();
        let refused = |args: &[&str]| {
            let (code, out, err) = run(args, b"");
            (code, out.is_empty(), err)
        };
        for (flavor, line) in [
            ("cms", "Error reading SMIME Content Info\n"),
            ("smime", "Error reading S/MIME message\n"),
        ] {
            assert_eq!(
                refused(&[flavor, "-verify", "-noverify", "-in", "/dev/zero"]),
                (2, true, line.to_string())
            );
            assert_eq!(
                refused(&[
                    flavor,
                    "-verify",
                    "-noverify",
                    "-inform",
                    "DER",
                    "-in",
                    &detached,
                    "-content",
                    "/dev/zero"
                ]),
                (
                    2,
                    true,
                    "Can't read content file /dev/zero\n".to_string()
                )
            );
        }
        assert_eq!(
            refused(&["cms", "-data_create", "-in", "/dev/zero"]),
            (
                2,
                true,
                "Can't open \"/dev/zero\" for reading, File too large\n".to_string()
            )
        );
    }

    #[test]
    fn a_message_past_the_library_default_length_reads() {
        let length = Limits::default().max_len + 1;
        let message = ContentInfo::data(&vec![0x5a; length]);
        let read = first_message(message.to_ber().to_vec()).expect("a message longer than 64 MiB");
        assert!(matches!(read.content(), Content::Data(content) if content.len() == length));
    }
}
