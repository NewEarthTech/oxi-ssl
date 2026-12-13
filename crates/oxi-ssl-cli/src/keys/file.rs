//! Reading key files and writing outputs, with the oracle's messages.
//!
//! A key file is read whole into a buffer that is wiped when it is
//! dropped, and grown by copying into a larger wiped buffer, so no copy of
//! a private key is left in freed memory. With no format given, a private
//! key is read as the oracle's store reads it, in any form it knows: DER
//! (PKCS#8, SEC 1, PKCS#1, or encrypted PKCS#8), PEM (those, and the
//! traditional PEM encryption), Microsoft's PRIVATEKEYBLOB and PVK, and
//! the first key of a PKCS #12 file.

use std::io::{ErrorKind, Read, Write};

use oxi_ssl::asn1::{Tag, ber_to_der};
use oxi_ssl::pem::Pem;
use oxi_ssl::pkcs::pkcs12::{BagValue, Limits, Pfx};
use oxi_ssl::pkcs::{
    DecodeOptions, EncryptedPrivateKeyInfo, Error, KeyAlgorithm, PrivateKey, PrivateKeyInfo,
    PublicKey,
};
use oxi_ssl::pkey::{ml_dsa, ml_kem};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::codec::KeyCodecs;
use super::pass::{self, Passphrase};
use crate::Io;
use crate::commands::strerror;
use crate::opts::{self, FileFormat};
use crate::stream::{MAX_INPUT, MIN_READ};

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const ENCRYPTED_PRIVATE_KEY_LABEL: &str = "ENCRYPTED PRIVATE KEY";
const EC_PRIVATE_KEY_LABEL: &str = "EC PRIVATE KEY";
const RSA_PRIVATE_KEY_LABEL: &str = "RSA PRIVATE KEY";
const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";
const RSA_PUBLIC_KEY_LABEL: &str = "RSA PUBLIC KEY";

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
    /// FILE", `Some("key")` gives "private key of key from FILE", and a
    /// description holding "private key" is said as it is.
    pub description: Option<&'static str>,
    /// The `-passin` passphrase that decrypts an encrypted key. Without
    /// one, an encrypted key is decrypted with the answer to a prompt.
    pub passphrase: Option<&'a [u8]>,
}

/// How an encrypted key in the file gets its passphrase: the one given,
/// or one prompt, asked when the first encrypted key is met. `path` is the
/// file the prompt names, `None` for stdin.
struct Unlock<'a> {
    given: Option<&'a [u8]>,
    path: Option<&'a [u8]>,
    asked: Option<Option<Passphrase>>,
}

impl Unlock<'_> {
    fn passphrase(&mut self, io: &mut Io<'_>) -> Option<&[u8]> {
        if let Some(given) = self.given {
            return Some(given);
        }
        let path = self.path;
        self.asked
            .get_or_insert_with(|| pass::prompt_input(path, io))
            .as_deref()
            .map(Vec::as_slice)
    }
}

/// What reading a private key needs besides the bytes: the ML-KEM and
/// ML-DSA settings, the passphrase, and the streams a prompt uses.
struct Reader<'r, 'a, 'io> {
    codecs: &'r KeyCodecs,
    unlock: Unlock<'a>,
    io: &'r mut Io<'io>,
}

impl KeySource<'_> {
    /// The private key, or `Err` after the oracle's message.
    ///
    /// # Errors
    ///
    /// When the file does not open or holds no private key it can read,
    /// an encrypted key included that the passphrase does not decrypt. A
    /// generator that fails while an ML-KEM key is checked counts as a key
    /// it cannot read, as the oracle reports it.
    pub fn private_key(&self, codecs: &KeyCodecs, io: &mut Io<'_>) -> Result<PrivateKey, Reported> {
        self.private_key_as(&self.what(), codecs, io)
    }

    /// The private key, as [`KeySource::private_key`] reads it, named
    /// `what` in the oracle's messages, such as "client certificate
    /// private key" for `s_client`.
    ///
    /// # Errors
    ///
    /// As for [`KeySource::private_key`].
    pub fn private_key_as(
        &self,
        what: &str,
        codecs: &KeyCodecs,
        io: &mut Io<'_>,
    ) -> Result<PrivateKey, Reported> {
        if !codecs.decodable() {
            return Err(self.unfetched(what, io));
        }
        let bytes = self.read_as(what, io)?;
        if codecs.base_alone() {
            return alone_private(&bytes, self.format, codecs)
                .ok_or_else(|| self.undecodable_as(what, io));
        }
        let mut reader = Reader {
            codecs,
            unlock: self.unlock(),
            io: &mut *io,
        };
        let key = match self.format {
            Some(FileFormat::Der) => reader.private_from_der(&bytes),
            Some(FileFormat::Pem) => reader.private_from_pem(&bytes),
            Some(FileFormat::Msblob) => PrivateKey::from_msblob(&bytes).ok(),
            Some(FileFormat::Pvk) => PrivateKey::from_pvk(&bytes).ok(),
            Some(FileFormat::Any) | None => reader
                .private_from_der(&bytes)
                .or_else(|| reader.private_from_pem(&bytes))
                .or_else(|| PrivateKey::from_msblob(&bytes).ok())
                .or_else(|| PrivateKey::from_pvk(&bytes).ok())
                .or_else(|| reader.private_from_pkcs12(&bytes)),
        };
        key.ok_or_else(|| self.undecodable_as(what, io))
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
        if !codecs.decodable() {
            return Err(self.unfetched(&self.what(), io));
        }
        let bytes = self.read(io)?;
        let private = self.path.is_some();
        if codecs.base_alone() {
            // The base provider alone reads no public key file, only the
            // public half of a private key it reads.
            return private
                .then(|| alone_private(&bytes, self.format, codecs))
                .flatten()
                .map(|key| key.public_key())
                .ok_or_else(|| self.undecodable(io));
        }
        let mut reader = Reader {
            codecs,
            unlock: self.unlock(),
            io: &mut *io,
        };
        let key = match self.format {
            Some(FileFormat::Der) => reader.public_from_der(&bytes, private),
            Some(FileFormat::Pem) => reader.public_from_pem(&bytes, private),
            Some(FileFormat::Msblob) => PublicKey::from_msblob(&bytes).ok(),
            Some(FileFormat::Pvk) => private
                .then(|| PrivateKey::from_pvk(&bytes).ok())
                .flatten()
                .map(|key| key.public_key()),
            Some(FileFormat::Any) | None => reader
                .public_from_der(&bytes, private)
                .or_else(|| reader.public_from_pem(&bytes, private))
                .or_else(|| PublicKey::from_msblob(&bytes).ok())
                .or_else(|| {
                    private
                        .then(|| PrivateKey::from_pvk(&bytes).ok())
                        .flatten()
                        .map(|key| key.public_key())
                }),
        };
        key.ok_or_else(|| self.undecodable(io))
    }

    fn unlock(&self) -> Unlock<'_> {
        Unlock {
            given: self.passphrase,
            path: self.path,
            asked: None,
        }
    }

    fn name(&self) -> &[u8] {
        self.path.unwrap_or(b"<stdin>")
    }

    fn what(&self) -> String {
        match self.description {
            // A description that names the private key itself, as `req`
            // names a CA's: "issuer private key from -CA arg".
            Some(description) if description.contains("private key") => description.to_string(),
            Some(description) => format!("private key of {description}"),
            None => "private key".to_string(),
        }
    }

    /// The whole file, or stdin. The oracle's message for a file that does
    /// not open names the reason, except that a file it may not read gets
    /// none and a folder is a file that holds no key.
    fn read(&self, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, Reported> {
        self.read_as(&self.what(), io)
    }

    fn read_as(&self, what: &str, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, Reported> {
        let read = match self.path {
            Some(path) => std::fs::File::open(opts::path(path)).and_then(|file| {
                let meta = file.metadata()?;
                if meta.is_dir() {
                    return Err(ErrorKind::IsADirectory.into());
                }
                read_input(file, meta.len())
            }),
            None => read_input(&mut io.stdin, 0),
        };
        read.map_err(|error| match error.kind() {
            ErrorKind::IsADirectory => self.undecodable(io),
            kind => {
                let reason = if kind == ErrorKind::PermissionDenied {
                    String::new()
                } else {
                    format!(": {}", strerror(&error))
                };
                say!(
                    io.stderr,
                    "Could not open file or uri for loading ",
                    what,
                    " from ",
                    self.name(),
                    reason
                );
                Reported
            }
        })
    }

    /// The oracle's message when its file store cannot be fetched under
    /// the `-propquery`: the file is not opened, so no reason follows.
    fn unfetched(&self, what: &str, io: &mut Io<'_>) -> Reported {
        say!(
            io.stderr,
            "Could not open file or uri for loading ",
            what,
            " from ",
            self.name()
        );
        Reported
    }

    fn undecodable(&self, io: &mut Io<'_>) -> Reported {
        self.undecodable_as(&self.what(), io)
    }

    fn undecodable_as(&self, what: &str, io: &mut Io<'_>) -> Reported {
        say!(
            io.stderr,
            "Could not find or decode ",
            what,
            " from ",
            self.name()
        );
        Reported
    }
}

/// The first [`MAX_INPUT`] bytes of an input a command takes whole, in a
/// buffer wiped on drop: a key file, or a request, certificate or parameter
/// file, which a device such as `/dev/zero` could fill without end. `size`
/// is the file's length when it is known.
///
/// # Errors
///
/// The first read error other than an interruption.
pub fn read_input(reader: impl Read, size: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let hint = usize::try_from(size.min(MAX_INPUT)).unwrap_or(0);
    read_secret(&mut reader.take(MAX_INPUT), hint)
}

/// Everything `reader` holds when that is at most [`MAX_INPUT`] bytes: a
/// certificate, request, CRL, message, or parameter file a command takes
/// whole, which a device such as `/dev/zero` could fill without end.
/// `size` is the file's length when it is known.
///
/// # Errors
///
/// [`too_large`] past [`MAX_INPUT`] bytes, and otherwise the first read
/// error other than an interruption.
pub fn read_capped(reader: impl Read, size: u64) -> std::io::Result<Vec<u8>> {
    let hint = usize::try_from(size.min(MAX_INPUT)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(hint.saturating_add(1));
    reader.take(MAX_INPUT + 1).read_to_end(&mut bytes)?;
    within(bytes, MAX_INPUT)
}

/// The file at `path`, as [`read_capped`] reads it.
///
/// # Errors
///
/// The error of opening it, and those of [`read_capped`].
pub fn read_file_capped(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata().map_or(0, |meta| meta.len());
    read_capped(file, size)
}

/// The whole of a regular file, which the oracle maps into memory rather
/// than reads: the size its metadata gives bounds the read, where
/// [`MAX_INPUT`] bounds a stream's, so a kernel file of size 0 that reads
/// on, such as `/proc/self/pagemap`, reads as empty, as the oracle maps
/// it. Anything else, a pipe or a device such as `/dev/zero`, which may
/// never end, is refused.
///
/// # Errors
///
/// [`ErrorKind::InvalidInput`] for a file that is not a regular file, and
/// otherwise the first read error other than an interruption.
pub fn read_mapped(file: std::fs::File) -> std::io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut bytes = Vec::new();
    file.take(meta.len()).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The file at `path` as [`read_file_capped`] reads it, except that a
/// folder and a file past [`MAX_INPUT`] read as empty: neither holds what a
/// command looks for, as the oracle finds nothing in a folder or in a long
/// file of zeros it reads to the end, and reads `/dev/zero` without end.
///
/// # Errors
///
/// The error of opening or reading any other file.
pub fn read_file_or_empty(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    or_empty(path, read_capped)
}

/// The file at `path` as [`read_file_or_empty`] reads it, in a buffer
/// wiped on drop, as [`read_secret_capped`] reads it: a file that may hold
/// a key in the clear, such as a PKCS #12 file written with `-keypbe NONE`.
///
/// # Errors
///
/// The error of opening or reading any other file.
pub fn read_secret_file_or_empty(path: &std::path::Path) -> std::io::Result<Zeroizing<Vec<u8>>> {
    or_empty(path, |file, size| read_secret_capped(file, size, MAX_INPUT))
}

/// What `read` makes of the file at `path` and its length, but nothing for
/// a folder or for a file `read` finds past its bound.
fn or_empty<T: Default>(
    path: &std::path::Path,
    read: impl FnOnce(std::fs::File, u64) -> std::io::Result<T>,
) -> std::io::Result<T> {
    if path.is_dir() {
        return Ok(T::default());
    }
    let file = std::fs::File::open(path)?;
    let size = file.metadata().map_or(0, |meta| meta.len());
    match read(file, size) {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::FileTooLarge | ErrorKind::IsADirectory
            ) =>
        {
            Ok(T::default())
        }
        read => read,
    }
}

/// Everything `reader` holds, in a buffer wiped on drop, when that is at
/// most `most` bytes, which is [`MAX_INPUT`] unless the oracle reads less:
/// a key or a key file a command takes whole. `size` is the file's length
/// when it is known.
///
/// # Errors
///
/// [`too_large`] past `most` bytes, and otherwise the first read error
/// other than an interruption.
pub fn read_secret_capped(
    reader: impl Read,
    size: u64,
    most: u64,
) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let hint = usize::try_from(size.min(most)).unwrap_or(0);
    within(
        read_secret(&mut reader.take(most.saturating_add(1)), hint)?,
        most,
    )
}

/// `bytes`, or [`too_large`] when they are more than `most`.
fn within<T: AsRef<[u8]>>(bytes: T, most: u64) -> std::io::Result<T> {
    if u64::try_from(bytes.as_ref().len()).is_ok_and(|len| len <= most) {
        Ok(bytes)
    } else {
        Err(too_large())
    }
}

/// The error of an input longer than a capped read takes, which reads as
/// C's `strerror(EFBIG)` does on every platform: `File too large`.
pub fn too_large() -> std::io::Error {
    std::io::Error::new(ErrorKind::FileTooLarge, "File too large")
}

/// Everything `reader` holds, in a buffer wiped on drop. `hint` is the
/// expected length, so a file whose size is known is read without growing.
/// Every read asks for at least 8 KiB, the size of std's stdin buffer.
///
/// # Errors
///
/// The first read error other than an interruption.
pub fn read_secret(reader: &mut dyn Read, hint: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(hint.saturating_add(1).max(MIN_READ)));
    loop {
        if buf.capacity() - buf.len() < MIN_READ {
            // Grow by copying into a new wiped buffer; the old one is
            // wiped as it drops, where `Vec`'s own growth would free it
            // unwiped.
            let size = buf.capacity().saturating_mul(2).max(buf.len() + MIN_READ);
            let mut bigger = Zeroizing::new(Vec::with_capacity(size));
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

/// A OneAsymmetricKey's `[1]` public key is an IMPLICIT BIT STRING, which
/// BER may send constructed (RFC 5958).
const ONE_ASYMMETRIC_KEY: [(u32, Tag); 1] = [(1, Tag::BIT_STRING)];

/// The longest DER a private key file is rewritten to.
const MAX_KEY_DER: usize = 1 << 20;

impl Reader<'_, '_, '_> {
    /// A private key in DER: PKCS#8, or in the BER that RFC 5958 asks
    /// readers to take and both oracles read, which is rewritten as DER
    /// first; an EC key as a SEC 1 ECPrivateKey, which OpenSSL 3.5 writes
    /// for EC keys; an RSA key as a PKCS#1 RSAPrivateKey; or an encrypted
    /// PKCS#8 key.
    fn private_from_der(&mut self, der: &[u8]) -> Option<PrivateKey> {
        pkcs8_from_der(der, self.codecs)
            .or_else(|| PrivateKey::from_sec1_der(der).ok())
            .or_else(|| PrivateKey::from_pkcs1_der(der).ok())
            .or_else(|| self.encrypted_from_der(der))
    }

    /// The private key a PEM block holds: PKCS#8 under `PRIVATE KEY` and,
    /// encrypted, `ENCRYPTED PRIVATE KEY`; SEC 1 under `EC PRIVATE KEY`;
    /// PKCS#1 under `RSA PRIVATE KEY`; and either of the last two under the
    /// traditional PEM encryption, whose headers ask for the passphrase.
    fn private_from_block(&mut self, block: &Pem) -> Option<PrivateKey> {
        if !block.headers().is_empty() {
            if !matches!(block.label(), EC_PRIVATE_KEY_LABEL | RSA_PRIVATE_KEY_LABEL) {
                return None;
            }
            let passphrase = self.unlock.passphrase(self.io)?;
            return PrivateKey::from_encrypted_traditional_block(block, passphrase).ok();
        }
        match block.label() {
            PRIVATE_KEY_LABEL => pkcs8_from_der(block.contents(), self.codecs),
            ENCRYPTED_PRIVATE_KEY_LABEL => self.encrypted_from_der(block.contents()),
            EC_PRIVATE_KEY_LABEL => PrivateKey::from_sec1_der(block.contents()).ok(),
            RSA_PRIVATE_KEY_LABEL => PrivateKey::from_pkcs1_der(block.contents()).ok(),
            _ => None,
        }
    }

    fn private_from_pem(&mut self, text: &[u8]) -> Option<PrivateKey> {
        oxi_ssl::pem::decode_all_with_headers(text)
            .ok()?
            .iter()
            .find_map(|block| self.private_from_block(block))
    }

    /// The first key of a PKCS #12 file, its MAC checked and its safes and
    /// shrouded key decrypted with the passphrase, which is asked for only
    /// when the bytes are a PFX.
    fn private_from_pkcs12(&mut self, der: &[u8]) -> Option<PrivateKey> {
        let pfx = Pfx::from_der(der, &Limits::default()).ok()?;
        let passphrase = self.unlock.passphrase(self.io)?;
        let (_, bags) = pfx.decrypt_all(passphrase).ok()?;
        bags.iter().find_map(|bag| match &bag.value {
            BagValue::Key(key) => key.private_key().ok(),
            _ => None,
        })
    }

    /// An encrypted PKCS#8 key, decrypted with the passphrase, which is
    /// asked for only when the bytes are an EncryptedPrivateKeyInfo. The
    /// ML-KEM and ML-DSA settings apply to the key inside, whose algorithm
    /// is known only once it is decrypted: when the two families' settings
    /// differ and the first read gives no ML-KEM key, it is read again
    /// with ML-DSA's.
    fn encrypted_from_der(&mut self, der: &[u8]) -> Option<PrivateKey> {
        let canonical = EncryptedPrivateKeyInfo::ber_to_der(der, MAX_KEY_DER).ok()?;
        EncryptedPrivateKeyInfo::from_der(&canonical).ok()?;
        let codecs = self.codecs;
        let passphrase = self.unlock.passphrase(self.io)?;
        let read = |options: DecodeOptions| {
            PrivateKey::from_encrypted_der_with(der, passphrase, &options, &mut SystemRng)
        };
        let kem = codecs.decode_options(ML_KEM);
        let dsa = codecs.decode_options(ML_DSA);
        match read(kem.clone()) {
            Ok(key) if kem == dsa || matches!(key, PrivateKey::MlKem(_)) => Some(key),
            Err(Error::DecryptionFailed | Error::UnsupportedEncryption) => None,
            _ if kem == dsa => None,
            _ => read(dsa).ok(),
        }
    }

    /// A public key, or the public half of a private key when `private`
    /// allows one: SubjectPublicKeyInfo, or an RSA key as a PKCS#1
    /// RSAPublicKey.
    fn public_from_der(&mut self, der: &[u8], private: bool) -> Option<PublicKey> {
        PublicKey::from_der(der)
            .or_else(|_| PublicKey::from_pkcs1_der(der))
            .ok()
            .or_else(|| {
                private
                    .then(|| self.private_from_der(der))
                    .flatten()
                    .map(|key| key.public_key())
            })
    }

    fn public_from_pem(&mut self, text: &[u8], private: bool) -> Option<PublicKey> {
        oxi_ssl::pem::decode_all_with_headers(text)
            .ok()?
            .iter()
            .find_map(|block| match block.label() {
                PUBLIC_KEY_LABEL => PublicKey::from_der(block.contents()).ok(),
                RSA_PUBLIC_KEY_LABEL => PublicKey::from_pkcs1_der(block.contents()).ok(),
                _ => private
                    .then(|| self.private_from_block(block))
                    .flatten()
                    .map(|key| key.public_key()),
            })
    }
}

/// A key of each family whose settings an encrypted key is read with.
const ML_KEM: KeyAlgorithm = KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512);
const ML_DSA: KeyAlgorithm = KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44);

/// A private key as the base provider alone reads it: an unencrypted
/// PKCS#8 key, in DER or under `PRIVATE KEY`, of a family
/// [`KeyCodecs::decodes_alone`] names.
fn alone_private(
    bytes: &[u8],
    format: Option<FileFormat>,
    codecs: &KeyCodecs,
) -> Option<PrivateKey> {
    let der = |der: &[u8]| {
        let canonical = ber_to_der(der, &ONE_ASYMMETRIC_KEY, MAX_KEY_DER).ok()?;
        let info = PrivateKeyInfo::from_der(&canonical).ok()?;
        KeyAlgorithm::from_oid(info.algorithm.oid())
            .filter(|&kind| KeyCodecs::decodes_alone(kind))?;
        pkcs8_from_der(der, codecs)
    };
    let pem = || {
        oxi_ssl::pem::decode_all_with_headers(bytes)
            .ok()?
            .iter()
            .filter(|block| block.label() == PRIVATE_KEY_LABEL && block.headers().is_empty())
            .find_map(|block| der(block.contents()))
    };
    match format {
        Some(FileFormat::Der) => der(bytes),
        Some(FileFormat::Pem) => pem(),
        Some(FileFormat::Any) | None => der(bytes).or_else(pem),
        Some(_) => None,
    }
}

fn pkcs8_from_der(der: &[u8], codecs: &KeyCodecs) -> Option<PrivateKey> {
    let der = ber_to_der(der, &ONE_ASYMMETRIC_KEY, MAX_KEY_DER).ok()?;
    let info = PrivateKeyInfo::from_der(&der).ok()?;
    let algorithm = KeyAlgorithm::from_oid(info.algorithm.oid())?;
    PrivateKey::from_pkcs8_with(&info, &codecs.decode_options(algorithm), &mut SystemRng).ok()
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

/// Inputs past the capped reader's bound, for the commands' tests.
#[cfg(test)]
pub(crate) mod flood {
    use std::io::Read;
    use std::path::PathBuf;

    use crate::stream::MAX_INPUT;

    /// How many bytes a flood gives before it ends: four times the bound,
    /// so that a read without the bound fails its test, where a stream
    /// that never ends would run the test out of memory.
    pub const FLOOD: u64 = 4 * MAX_INPUT;

    /// The most bytes a capped read may take of a flood: the bound, one
    /// byte that says there is more, and what one read of stdin buffers.
    pub const TAKEN: u64 = MAX_INPUT + (1 << 16);

    /// [`FLOOD`] zero bytes, counting how many were taken.
    #[derive(Default)]
    pub struct Zeros {
        pub taken: u64,
    }

    impl Read for Zeros {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let left = usize::try_from(FLOOD - self.taken).unwrap_or(usize::MAX);
            let n = buf.len().min(left);
            buf.get_mut(..n).unwrap_or_default().fill(0);
            self.taken += n as u64;
            Ok(n)
        }
    }

    /// Runs `args` in process with a flood of zeros on stdin, returning the
    /// exit code, stdout, stderr, and how many bytes stdin gave.
    pub fn run(args: &[&str]) -> (u8, String, String, u64) {
        let args: Vec<Vec<u8>> = args.iter().map(|arg| arg.as_bytes().to_vec()).collect();
        let mut zeros = Zeros::default();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = crate::commands::dispatch(
            &args,
            &mut crate::Io {
                stdin: crate::Stdin::new(&mut zeros),
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
            zeros.taken,
        )
    }

    /// An empty folder of `test`'s own.
    fn folder(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-flood-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("folder");
        dir
    }

    /// A file a test made in a folder of its own, deleted with the folder
    /// when it is dropped, by a test that fails too.
    pub struct Made(PathBuf);

    impl Made {
        /// The file's name, as a command line gives it.
        pub fn name(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl std::ops::Deref for Made {
        type Target = std::path::Path;

        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Made {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// A file of `bytes` in a folder of `test`'s own.
    pub fn file(test: &str, bytes: &[u8]) -> Made {
        let path = folder(test).join("file");
        std::fs::write(&path, bytes).expect("written");
        Made(path)
    }

    /// A file of `text` and then newlines, one byte past [`MAX_INPUT`]: what
    /// a command reads whole is refused, where the oracle finds `text` in
    /// it.
    pub fn oversized(test: &str, text: &[u8]) -> Made {
        let path = folder(test).join("big");
        let mut bytes = text.to_vec();
        bytes.resize(usize::try_from(MAX_INPUT + 1).expect("fits"), b'\n');
        std::fs::write(&path, bytes).expect("written");
        Made(path)
    }

    /// A FIFO that gives [`FLOOD`] zero bytes to the first reader to open
    /// it, and the thread writing them, which returns how many it wrote
    /// before the reader closed it. A reader that stops at the bound leaves
    /// that well under twice [`MAX_INPUT`], the pipe's buffer included.
    /// `mkfifo` makes it, so this is for Unix.
    #[cfg(unix)]
    pub fn fifo(test: &str) -> (Made, std::thread::JoinHandle<u64>) {
        let path = folder(test).join("fifo");
        let mut mkfifo = std::process::Command::new("mkfifo")
            .arg(&path)
            .spawn()
            .expect("mkfifo");
        let made = within_deadline(|| mkfifo.try_wait().ok().flatten());
        assert!(made.is_some_and(|status| status.success()), "mkfifo");
        let writing = path.clone();
        let writer = std::thread::spawn(move || {
            let Ok(mut fifo) = std::fs::OpenOptions::new().write(true).open(&writing) else {
                return 0;
            };
            let piece = vec![0u8; 1 << 16];
            let mut written = 0;
            while written < FLOOD {
                match std::io::Write::write(&mut fifo, &piece) {
                    Ok(n) => written += n as u64,
                    Err(_) => break,
                }
            }
            written
        });
        (Made(path), writer)
    }

    /// Asserts that a read of a [`fifo`] stopped at the bound: the writer
    /// wrote less than twice [`MAX_INPUT`] before the reader closed it.
    #[cfg(unix)]
    pub fn assert_stopped(writer: std::thread::JoinHandle<u64>) {
        assert!(
            within_deadline(|| writer.is_finished().then_some(())).is_some(),
            "the writer ends"
        );
        let written = writer.join().unwrap_or_default();
        assert!(written < 2 * MAX_INPUT, "{written} bytes written");
    }

    /// What `ready` gives once it gives something, polled for up to a
    /// minute, which a loaded machine needs.
    #[cfg(unix)]
    fn within_deadline<T>(mut ready: impl FnMut() -> Option<T>) -> Option<T> {
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_secs(60) {
            if let Some(value) = ready() {
                return Some(value);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read};

    use super::flood::{FLOOD, Zeros};
    use super::{read_capped, read_secret, read_secret_capped};
    use crate::stream::MAX_INPUT;

    /// Input of exactly the bound reads whole; one byte more is refused as
    /// `File too large`, after taking one byte past the bound and no more,
    /// however long the input would go on.
    #[test]
    fn the_capped_reader_takes_the_bound_and_one_byte() {
        let bound = usize::try_from(MAX_INPUT).expect("fits");
        let exact = vec![7u8; bound];
        assert_eq!(
            read_capped(exact.as_slice(), 0).map(|b| b.len()).ok(),
            Some(bound)
        );
        assert_eq!(
            read_secret_capped(exact.as_slice(), MAX_INPUT, MAX_INPUT)
                .map(|b| b.len())
                .ok(),
            Some(bound)
        );
        let mut zeros = Zeros::default();
        let refused = read_capped(&mut zeros, 0).map(|b| b.len());
        let error = refused.expect_err("refused");
        assert_eq!(
            (error.kind(), error.to_string(), zeros.taken),
            (
                ErrorKind::FileTooLarge,
                "File too large".to_string(),
                MAX_INPUT + 1
            )
        );
        let mut zeros = Zeros::default();
        let refused = read_secret_capped(&mut zeros, 0, MAX_INPUT).map(|b| b.len());
        assert_eq!(
            (refused.map_err(|e| e.kind()), zeros.taken),
            (Err(ErrorKind::FileTooLarge), MAX_INPUT + 1)
        );
        let mut rest = Vec::new();
        let left = zeros.take(1).read_to_end(&mut rest).ok();
        assert_eq!((left, FLOOD > MAX_INPUT + 1), (Some(1), true));
    }

    /// A reader that hands out at most three bytes a call, and keeps the
    /// smallest read it was asked for.
    struct Trickle<'a> {
        data: &'a [u8],
        smallest: usize,
    }

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.smallest = self.smallest.min(buf.len());
            let n = buf.len().min(3).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// The whole input comes back across growth, and no read asks for less
    /// than std's stdin buffer holds, which a read that size bypasses.
    #[test]
    fn secrets_read_whole_and_never_through_a_small_read() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let mut reader = Trickle {
            data: &data,
            smallest: usize::MAX,
        };
        let read = read_secret(&mut reader, 0).map(|buf| buf.to_vec());
        assert_eq!((read.ok(), reader.smallest), (Some(data), 8 * 1024));
    }

    /// A reader that hands out `data` 4 KiB at a time and notes, without
    /// allocating, the first eight buffers it reads into, by the addresses
    /// each starts and ends at: the slice it is given starts as many bytes
    /// into its buffer as it has handed out, and runs to the buffer's end.
    struct Watch<'a> {
        data: &'a [u8],
        handed: usize,
        buffers: [(usize, usize); 8],
        seen: usize,
    }

    impl std::io::Read for Watch<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let at = buf.as_ptr().addr();
            let buffer = (at - self.handed, at + buf.len());
            if self.seen == 0 || self.buffers.get(self.seen - 1) != Some(&buffer) {
                if let Some(slot) = self.buffers.get_mut(self.seen) {
                    *slot = buffer;
                }
                self.seen += 1;
            }
            let n = buf.len().min(4096).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            self.handed += n;
            Ok(n)
        }
    }

    /// A secret grows by moving into a new buffer while the one it fills
    /// is still held, to be wiped as it drops, so each buffer lies apart
    /// from the one before it. A buffer grown in place, as `Vec::reserve`
    /// may grow it, overlaps the one before, and leaves the old bytes
    /// unwiped when it moves instead, which only a probe of freed memory
    /// sees.
    #[test]
    fn a_secret_grows_into_a_buffer_apart_from_the_last() {
        let data = vec![7u8; 100_000];
        let mut reader = Watch {
            data: &data,
            handed: 0,
            buffers: [(0, 0); 8],
            seen: 0,
        };
        let read = read_secret(&mut reader, 0).map(|buf| buf.len());
        assert_eq!(read.ok(), Some(data.len()));
        let buffers = &reader.buffers[..reader.seen.min(8)];
        assert!(buffers.len() >= 4, "{buffers:x?}");
        for pair in buffers.windows(2) {
            let ((start, end), (next_start, next_end)) = (pair[0], pair[1]);
            assert!(next_end <= start || end <= next_start, "{buffers:x?}");
        }
    }

    /// A regular file is read whole, however long, as the oracle maps one;
    /// a folder and a FIFO are refused unread.
    #[cfg(unix)]
    #[test]
    fn only_a_regular_file_is_read_whole() {
        use super::flood;
        use super::read_mapped;

        let long = flood::oversized("mapped", b"x");
        let read = read_mapped(std::fs::File::open(&*long).expect("opens")).map(|b| b.len() as u64);
        assert_eq!(read.ok(), Some(MAX_INPUT + 1));
        let folder = long.parent().expect("folder");
        let refused = read_mapped(std::fs::File::open(folder).expect("opens"));
        assert_eq!(
            refused.map_err(|e| e.kind()).err(),
            Some(ErrorKind::InvalidInput)
        );
        let (fifo, writer) = flood::fifo("mapped-fifo");
        let refused = read_mapped(std::fs::File::open(&*fifo).expect("opens"));
        assert_eq!(
            refused.map_err(|e| e.kind()).err(),
            Some(ErrorKind::InvalidInput)
        );
        flood::assert_stopped(writer);
    }

    /// A file a store opens reads into a wiped buffer as the plain reader
    /// reads it: whole, and a folder and a file past the bound as empty.
    #[test]
    fn a_secret_file_reads_as_the_plain_reader_reads_it() {
        use super::{flood, read_file_or_empty, read_secret_file_or_empty};

        let long = flood::oversized("secret-file", b"x");
        let folder = long.parent().expect("folder");
        let short = folder.join("short");
        std::fs::write(&short, b"a key").expect("writes");
        for (path, expected) in [(&*long, &b""[..]), (folder, b""), (&short, b"a key")] {
            let secret: zeroize::Zeroizing<Vec<u8>> =
                read_secret_file_or_empty(path).expect("reads");
            let plain = read_file_or_empty(path).expect("reads");
            assert_eq!(
                (secret.as_slice(), plain.as_slice()),
                (expected, expected),
                "{}",
                path.display()
            );
        }
        let missing = read_secret_file_or_empty(&folder.join("missing"));
        assert_eq!(
            missing.map_err(|error| error.kind()).err(),
            Some(ErrorKind::NotFound)
        );
    }

    /// A regular file is read as far as its size says, as the oracle maps
    /// that much of it: a kernel file whose size is 0 reads as empty,
    /// though it reads on (`/proc/self/pagemap` for hundreds of GiB).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_mapped_read_stops_at_the_files_size() {
        let status: std::path::PathBuf = ["/", "proc", "self", "status"].iter().collect();
        let file = std::fs::File::open(&status).expect("opens");
        assert_eq!(file.metadata().map(|meta| meta.len()).ok(), Some(0));
        let read = super::read_mapped(file).map(|bytes| bytes.len());
        assert_eq!(read.ok(), Some(0));
    }
}
