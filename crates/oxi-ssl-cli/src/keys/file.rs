//! Reading key files and writing outputs, with the oracle's messages.
//!
//! A key file is read whole into a buffer that is wiped when it is
//! dropped, and grown by copying into a larger wiped buffer, so no copy of
//! a private key is left in freed memory.

use std::io::{ErrorKind, Read, Write};

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PrivateKeyInfo, PublicKey};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::codec::KeyCodecs;
use crate::Io;
use crate::commands::strerror;
use crate::opts::{self, FileFormat};

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";

/// A failure already reported on stderr in the oracle's words, so the
/// caller only has to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reported;

/// Where a key is read from and how the oracle's messages name it.
#[derive(Clone, Copy, Debug)]
pub struct KeySource<'a> {
    /// The file, or `None` for stdin.
    pub path: Option<&'a [u8]>,
    /// `-inform` or `-keyform`. `None`, and the formats read as either,
    /// read PEM or DER.
    pub format: Option<FileFormat>,
    /// What the messages say the key is: `None` gives "private key from
    /// FILE", and `Some("key")` gives "private key of key from FILE".
    pub description: Option<&'static str>,
}

impl KeySource<'_> {
    /// The private key, or `Err` after the oracle's message.
    ///
    /// # Errors
    ///
    /// When the file does not open or holds no private key it can read. A
    /// generator that fails while an ML-KEM key is checked counts as a key
    /// it cannot read, as the oracle reports it.
    pub fn private_key(&self, codecs: &KeyCodecs, io: &mut Io<'_>) -> Result<PrivateKey, Reported> {
        let bytes = self.read(io)?;
        let key = match self.format {
            Some(FileFormat::Der) => private_from_der(&bytes, codecs),
            Some(FileFormat::Pem) => private_from_pem(&bytes, codecs),
            Some(FileFormat::Any) | None => {
                private_from_der(&bytes, codecs).or_else(|| private_from_pem(&bytes, codecs))
            }
            Some(FileFormat::Microsoft) => None,
        };
        key.ok_or_else(|| self.undecodable(io))
    }

    /// The public key, from a public key file or the public half of a
    /// private key file, or `Err` after the oracle's message. From stdin
    /// the oracle reads public keys only, so a private key there is
    /// refused.
    ///
    /// # Errors
    ///
    /// When the file does not open or holds no key it can read.
    pub fn public_key(&self, codecs: &KeyCodecs, io: &mut Io<'_>) -> Result<PublicKey, Reported> {
        let bytes = self.read(io)?;
        let codecs = self.path.is_some().then_some(codecs);
        let key = match self.format {
            Some(FileFormat::Der) => public_from_der(&bytes, codecs),
            Some(FileFormat::Pem) => public_from_pem(&bytes, codecs),
            Some(FileFormat::Any) | None => {
                public_from_der(&bytes, codecs).or_else(|| public_from_pem(&bytes, codecs))
            }
            Some(FileFormat::Microsoft) => None,
        };
        key.ok_or_else(|| self.undecodable(io))
    }

    fn name(&self) -> &[u8] {
        self.path.unwrap_or(b"<stdin>")
    }

    fn what(&self) -> String {
        match self.description {
            Some(description) => format!("private key of {description}"),
            None => "private key".to_string(),
        }
    }

    fn read(&self, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, Reported> {
        let read = match self.path {
            Some(path) => std::fs::File::open(opts::path(path)).and_then(|mut file| {
                let len = file.metadata().map_or(0, |meta| meta.len());
                read_secret(&mut file, usize::try_from(len).unwrap_or(0))
            }),
            None => read_secret(io.stdin, 0),
        };
        read.map_err(|error| {
            say!(
                io.stderr,
                "Could not open file or uri for loading ",
                self.what(),
                " from ",
                self.name(),
                ": ",
                strerror(&error)
            );
            Reported
        })
    }

    fn undecodable(&self, io: &mut Io<'_>) -> Reported {
        say!(
            io.stderr,
            "Could not find or decode ",
            self.what(),
            " from ",
            self.name()
        );
        Reported
    }
}

/// Everything `reader` holds, in a buffer wiped on drop. `hint` is the
/// expected length, so a file whose size is known is read without growing.
///
/// # Errors
///
/// The first read error other than an interruption.
pub fn read_secret(reader: &mut dyn Read, hint: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(hint.saturating_add(1).max(4096)));
    loop {
        if buf.len() == buf.capacity() {
            // Grow by copying into a new wiped buffer; the old one is
            // wiped as it drops, where `Vec`'s own growth would free it
            // unwiped.
            let mut bigger = Zeroizing::new(Vec::with_capacity(buf.capacity().saturating_mul(2)));
            bigger.extend_from_slice(&buf);
            buf = bigger;
        }
        let filled = buf.len();
        let capacity = buf.capacity();
        buf.resize(capacity, 0);
        match reader.read(buf.get_mut(filled..).unwrap_or_default()) {
            Ok(0) => {
                buf.truncate(filled);
                return Ok(buf);
            }
            Ok(read) => buf.truncate(filled + read),
            Err(error) if error.kind() == ErrorKind::Interrupted => buf.truncate(filled),
            Err(error) => return Err(error),
        }
    }
}

fn private_from_der(der: &[u8], codecs: &KeyCodecs) -> Option<PrivateKey> {
    let info = PrivateKeyInfo::from_der(der).ok()?;
    let algorithm = KeyAlgorithm::from_oid(info.algorithm.oid())?;
    PrivateKey::from_pkcs8_with(&info, &codecs.decode_options(algorithm), &mut SystemRng).ok()
}

fn private_from_pem(text: &[u8], codecs: &KeyCodecs) -> Option<PrivateKey> {
    oxi_ssl::pem::decode_all(text)
        .ok()?
        .iter()
        .filter(|block| block.label() == PRIVATE_KEY_LABEL)
        .find_map(|block| private_from_der(block.contents(), codecs))
}

/// A public key, or the public half of a private key when `private`
/// gives the settings to read one with.
fn public_from_der(der: &[u8], private: Option<&KeyCodecs>) -> Option<PublicKey> {
    PublicKey::from_der(der).ok().or_else(|| {
        private
            .and_then(|codecs| private_from_der(der, codecs))
            .map(|key| key.public_key())
    })
}

fn public_from_pem(text: &[u8], private: Option<&KeyCodecs>) -> Option<PublicKey> {
    oxi_ssl::pem::decode_all(text)
        .ok()?
        .iter()
        .find_map(|block| match block.label() {
            PUBLIC_KEY_LABEL => PublicKey::from_der(block.contents()).ok(),
            PRIVATE_KEY_LABEL => private
                .and_then(|codecs| private_from_der(block.contents(), codecs))
                .map(|key| key.public_key()),
            _ => None,
        })
}

/// What `pkeyutl -in` names: a file, or stdin when the option is absent
/// or names `-`, as the oracle takes it there.
pub enum Input {
    /// Standard input. `name` is how the one-shot error names it: `-`,
    /// or `(null)` with no `-in`.
    Stdin {
        /// The name in the oracle's one-shot message.
        name: &'static str,
    },
    /// An open file.
    File(std::fs::File),
}

/// Opens `-in`, or says why not as the oracle does:
/// `Can't open "FILE" for reading, REASON`. `-` and no file are stdin.
///
/// # Errors
///
/// [`Reported`] when the file does not open.
pub fn open_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Input, Reported> {
    let path = match path {
        None => return Ok(Input::Stdin { name: "(null)" }),
        Some(b"-") => return Ok(Input::Stdin { name: "-" }),
        Some(path) => path,
    };
    match std::fs::File::open(opts::path(path)) {
        Ok(file) => Ok(Input::File(file)),
        Err(error) => {
            say!(
                io.stderr,
                "Can't open \"",
                path,
                "\" for reading, ",
                strerror(&error)
            );
            Err(Reported)
        }
    }
}

/// Who may read a file a command creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The process's usual mode, for public output.
    Public,
    /// The owner only, for anything that holds a secret, as the oracle
    /// creates private key files and shared secrets.
    Private,
}

/// Where a command writes: stdout, for no output file or the name `-` as
/// the oracle takes it for every output option but `-writerand`, or a file.
pub enum Output<'p> {
    /// Standard output.
    Stdout,
    /// A file, and the name it was given.
    File(std::fs::File, &'p [u8]),
}

impl Output<'_> {
    /// Writes all of `bytes`, flushing stdout so that a failure shows here.
    ///
    /// # Errors
    ///
    /// The error that stopped the write.
    pub fn write_all(&mut self, bytes: &[u8], stdout: &mut dyn Write) -> std::io::Result<()> {
        match self {
            Self::Stdout => stdout.write_all(bytes).and_then(|()| stdout.flush()),
            Self::File(file, _) => file.write_all(bytes),
        }
    }

    /// Says on `stderr` that writing failed, prefixed with `command`, and
    /// returns the exit code 1: `pkey: Can't write to "FILE", REASON`, or
    /// `to stdout`. The oracle says nothing and exits 0, losing the output,
    /// a newly generated private key included; oxi-ssl does not.
    pub fn failed(&self, command: &str, error: &std::io::Error, stderr: &mut dyn Write) -> u8 {
        match self {
            Self::Stdout => say!(
                stderr,
                command,
                ": Can't write to stdout, ",
                strerror(error)
            ),
            Self::File(_, name) => say!(
                stderr,
                command,
                ": Can't write to \"",
                name,
                "\", ",
                strerror(error)
            ),
        }
        1
    }
}

/// Opens an output: stdout for no `path` or `-`, else the file, created or
/// truncated, or says why not as the oracle does, `PREFIX: Can't open
/// "FILE" for writing, REASON`, without the prefix when `command` is
/// `None`, and returns the error.
///
/// # Errors
///
/// The error that kept the file from opening.
pub fn create_output<'p>(
    path: Option<&'p [u8]>,
    access: Access,
    command: Option<&str>,
    io: &mut Io<'_>,
) -> std::io::Result<Output<'p>> {
    let path = match path {
        None | Some(b"-") => return Ok(Output::Stdout),
        Some(path) => path,
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if access == Access::Private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = access;
    match options.open(opts::path(path)) {
        Ok(file) => Ok(Output::File(file, path)),
        Err(error) => {
            let prefix = command
                .map(|command| format!("{command}: "))
                .unwrap_or_default();
            say!(
                io.stderr,
                prefix,
                "Can't open \"",
                path,
                "\" for writing, ",
                strerror(&error)
            );
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_secret;

    /// A reader that hands out at most three bytes a call.
    struct Trickle<'a>(&'a [u8]);

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(3).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn secrets_read_whole_across_growth() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let read = read_secret(&mut Trickle(&data), 0).map(|buf| buf.to_vec());
        assert_eq!(read.ok(), Some(data));
    }
}
