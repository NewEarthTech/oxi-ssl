//! `dgst -sign`, `-verify`, and `-prverify`: sign one input, or verify its
//! signature (openssl-dgst(1)).
//!
//! ML-DSA, SLH-DSA, Ed25519, and Ed448 keys sign the message itself, so no
//! digest may be named; the oracle then refuses the key with `Error
//! setting context`. An RSA, RSA-PSS, or EC key signs the input's digest,
//! under SHA-256 or an RSA-PSS key's restriction unless a digest is named:
//! RSA with PKCS#1 v1.5, PSS, or X9.31 as `-sigopt` sets it, ECDSA with a
//! random nonce or RFC 6979's (`nonce-type:1`). The checks
//! run in the oracle's order: the missing `-signature`, the `-out` file, a
//! MAC given too, the key, the digest, each `-sigopt`, `-xoflen`, the
//! signature file, and the input, which must be stdin or a regular file.
//! A signature prints raw unless `-hex` came after any `-binary`.

use std::io::Read;

use oxi_ssl::asn1::{Integer, Reader};
use oxi_ssl::hash::{Algorithm, Hasher, MessageDigest};
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl::pkey::ec::Curve;

use super::{Format, Options, Style, coreutils_name, hex_pair, strerror};
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, KeySource, create_output, read_capped, read_mapped};
use crate::keys::signature::{self, SignatureParams};
use crate::keys::split_pkeyopt;
use crate::keys::table::{KeyType, Operation};
use crate::opts::{self, FileFormat};

/// What a signing `dgst` command line asks for.
pub(super) struct SignRequest<'a> {
    key: &'a [u8],
    /// `-verify` came, so the key is read as a public key.
    public_key: bool,
    /// `-verify` or `-prverify` came.
    verify: bool,
    keyform: Option<FileFormat>,
    signature: Option<&'a [u8]>,
    sigopts: &'a [&'a [u8]],
    /// The digest named, by an option or by the command's name.
    digest: Option<MessageDigest>,
    /// The `-passin` passphrase that decrypts an encrypted private key.
    passphrase: Option<&'a [u8]>,
    /// `-hmac`, its kin, or `-mac` came too.
    mac: bool,
    /// How the key file reads: a `-propquery` may match no decoder.
    codecs: &'a KeyCodecs,
    /// Whether the `-propquery`, if any, matches the default provider's
    /// algorithms, without which nothing is signed or verified.
    algorithms: bool,
    xoflen: bool,
    out: Option<&'a [u8]>,
    /// The one input file; stdin without it.
    file: Option<&'a [u8]>,
    format: Format,
}

impl<'a> SignRequest<'a> {
    /// The request `options` make with the key file `key`, the digest
    /// named, and the `-passin` passphrase.
    pub(super) fn new(
        options: &'a Options<'a>,
        key: &'a [u8],
        digest: Option<MessageDigest>,
        passphrase: Option<&'a [u8]>,
    ) -> Self {
        Self {
            key,
            public_key: options.public_key,
            verify: options.verify,
            keyform: options.keyform,
            signature: options.signature,
            sigopts: &options.sigopts,
            digest,
            passphrase,
            mac: options.hmac.is_some() || options.mac.is_some(),
            codecs: &options.codecs,
            algorithms: options.providers.query_matches(),
            xoflen: options.xoflen.is_some(),
            out: options.out,
            file: options.files.first().copied(),
            format: options.format,
        }
    }
}

/// The key `-sign`, `-verify`, or `-prverify` named.
enum Key {
    Private(PrivateKey),
    Public(PublicKey),
}

/// Runs the request and returns the exit code; `Err` carries the code of
/// a request that stopped early, after saying why.
pub(super) fn run(request: &SignRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    if request.verify && request.signature.is_none() {
        return Err(fail(
            io,
            "No signature to verify: use the -signature option",
        ));
    }
    let mut out = create_output(request.out, Access::Public, None, io).map_err(|_| 1u8)?;
    if request.mac {
        return Err(fail(io, "MAC and signing key cannot both be specified"));
    }
    let key = load_key(request, io)?;
    if !request.algorithms {
        return Err(fail(io, "Error setting context"));
    }
    let public = match &key {
        Key::Private(key) => key.public_key(),
        Key::Public(key) => key.clone(),
    };
    let algorithm = public.algorithm();
    let mut params = SignatureParams::for_key(&public, request.verify);
    // RSA and ECDSA sign the digest this command makes; the others sign
    // the message.
    let signs_digest = matches!(
        algorithm,
        KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss | KeyAlgorithm::Ec
    );
    let signs = KeyType::of(algorithm).is_some_and(|row| row.can(Operation::Sign));
    let digest = match request.digest {
        _ if !signs => None,
        Some(MessageDigest::Hash(digest)) if signs_digest => Some(digest),
        None if signs_digest => Some(params.default_digest()),
        None => None,
        Some(_) => return Err(fail(io, "Error setting context")),
    };
    if !signs {
        return Err(fail(io, "Error setting context"));
    }
    if let Some(digest) = digest
        && params.prehashed(digest).is_none()
    {
        return Err(fail(io, "Error setting context"));
    }
    for &opt in request.sigopts {
        let (name, value) = split_pkeyopt(opt);
        if value
            .and_then(|value| params.set(algorithm, name, value))
            .is_none()
        {
            return Err(fail(
                io,
                [b"Signature parameter error \"", opt, b"\""].concat(),
            ));
        }
    }
    if request.xoflen {
        return Err(fail(io, "Length can only be specified for XOF"));
    }
    let signature = match request.signature {
        Some(path) => Some(read_signature(path, signature_len(&public), io)?),
        None => None,
    };
    let message = match digest {
        Some(digest) => hash_input(digest, request.file, io)?,
        None => read_input(request.file, io)?,
    };
    let name = request.file.unwrap_or(b"stdin");
    let result = match (key, signature) {
        (key, Some(signature)) if request.verify => {
            let public = match key {
                Key::Private(key) => key.public_key(),
                Key::Public(key) => key,
            };
            if matches!(public, PublicKey::Ec { .. }) && !ecdsa_sig_value(&signature) {
                return Err(fail(io, "Error verifying data"));
            }
            let verified = signature::verify(&public, &params, &message, &signature);
            let line: &[u8] = if verified {
                b"Verified OK\n"
            } else {
                b"Verification failure\n"
            };
            out.write_all(line, io.stdout).map(|()| u8::from(!verified))
        }
        (_, Some(_)) => return Err(fail(io, "Error verifying data")),
        (Key::Private(key), None) => {
            let Some(signed) = signature::sign(&key, &params, &message) else {
                return Err(fail(io, "Error signing data"));
            };
            let label = match (digest, request.file) {
                (Some(digest), Some(_)) => format!("{}-{}", algorithm.name(), digest.name()),
                (Some(digest), None) => digest.name().to_string(),
                (None, Some(_)) => algorithm.name().to_string(),
                (None, None) => String::new(),
            };
            let text = render(&signed, request.format, &label, name);
            out.write_all(&text, io.stdout).map(|()| 0)
        }
        (Key::Public(_), None) => return Err(fail(io, "Error signing data")),
    };
    Ok(result.unwrap_or_else(|error| out.failed("dgst", &error, io.stderr)))
}

/// Prints `line` on stderr and returns the exit code 1.
fn fail(io: &mut Io<'_>, line: impl AsRef<[u8]>) -> u8 {
    say!(io.stderr, line);
    1
}

/// The digest under `digest` of the input, read in pieces however long it
/// is: stdin, or a file, which must be a regular file because the oracle
/// maps it into memory.
fn hash_input(digest: Algorithm, path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    let mut hasher = Hasher::new(digest);
    match path {
        None => feed(&mut hasher, &mut io.stdin).map_err(|_| fail(io, "Read error in stdin"))?,
        Some(path) => {
            let mut file = open_mapped(path, io)?;
            feed(&mut hasher, &mut file).map_err(|_| fail(io, MAP_FAILED))?;
        }
    }
    let mut out = vec![0; digest.output_len()];
    match hasher.finalize_into(&mut out) {
        Ok(()) => Ok(out),
        Err(_) => Ok(Vec::new()),
    }
}

/// Hashes what `reader` holds, a piece at a time.
fn feed(hasher: &mut Hasher, reader: &mut dyn Read) -> std::io::Result<()> {
    let mut piece = vec![0; 1 << 16];
    loop {
        match reader.read(&mut piece) {
            Ok(0) => return Ok(()),
            Ok(read) => hasher.update(piece.get(..read).unwrap_or_default()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// The key, read with the `-passin` passphrase for a private key. A public
/// key is read without it, as the oracle reads it: an encrypted private key
/// there is asked for at a prompt.
fn load_key(request: &SignRequest<'_>, io: &mut Io<'_>) -> Result<Key, u8> {
    let source = KeySource {
        path: Some(request.key),
        format: request.keyform,
        description: request.public_key.then_some("public key"),
        passphrase: request.passphrase.filter(|_| !request.public_key),
    };
    let key = if request.public_key {
        source.public_key(request.codecs, io).map(Key::Public)
    } else {
        source.private_key(request.codecs, io).map(Key::Private)
    };
    key.map_err(|_| 1)
}

/// The `-signature` file's first `len` bytes, all the oracle reads of it:
/// the bytes after the longest signature the key makes are left unread,
/// so a signature followed by other bytes verifies, and `/dev/zero` gives
/// zeros that verify under no key. The oracle tells a file that does not
/// open from one it cannot read, and an empty file is one it cannot read.
fn read_signature(path: &[u8], len: usize, io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    let file = std::fs::File::open(opts::path(path))
        .map_err(|_| fail(io, [b"Error opening signature file ", path].concat()))?;
    match read_capped(file.take(len as u64), len as u64) {
        Ok(signature) if !signature.is_empty() => Ok(signature),
        _ => Err(fail(io, [b"Error reading signature file ", path].concat())),
    }
}

/// The longest signature `key` makes, which the oracle reads of a
/// `-signature` file: RSA's is the modulus's length; ECDSA's an
/// ECDSA-Sig-Value whose two INTEGERs each take a byte more than the
/// order when its top bit is set, as P-256's and P-384's is; EdDSA's,
/// ML-DSA's and SLH-DSA's are fixed. A key that signs nothing never gets
/// here.
fn signature_len(key: &PublicKey) -> usize {
    match key {
        PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. } => key.size(),
        PublicKey::Ec { key, .. } => match key.curve() {
            Curve::P256 => 72,
            Curve::P384 => 104,
            // P-521's, the longest.
            _ => 139,
        },
        PublicKey::Ed25519(_) => 64,
        PublicKey::Ed448(_) => 114,
        PublicKey::MlDsa(key) => key.parameter_set().signature_len(),
        PublicKey::SlhDsa(key) => key.parameter_set().signature_len(),
        _ => 0,
    }
}

/// Whether `signature` is one DER ECDSA-Sig-Value (X9.62, RFC 5480
/// section 2.2.3), a SEQUENCE of two INTEGERs neither below zero, with
/// nothing after it. The oracle reports any other bytes as an error
/// verifying data, and values out of range as a signature that does not
/// verify.
fn ecdsa_sig_value(signature: &[u8]) -> bool {
    let mut outer = Reader::new(signature);
    let Ok(mut fields) = outer.read_sequence() else {
        return false;
    };
    let (Ok(r), Ok(s)) = (fields.read::<Integer<'_>>(), fields.read::<Integer<'_>>()) else {
        return false;
    };
    fields.finish().is_ok() && outer.finish().is_ok() && !r.is_negative() && !s.is_negative()
}

/// What the oracle says of an input file it cannot map into memory.
const MAP_FAILED: &str = "Error: failed to use memory-mapped file";

/// The whole input, for an algorithm that signs the message itself: stdin,
/// which past 16 MiB, or on a read error, ends the command with no message
/// but the oracle's error stack, as 4.1.1's does, or a file, which
/// [`read_mapped`] reads to its length. A regular file of length 0 may
/// still hold bytes, as `/proc/version` does, which the oracle reads and
/// signs: it is read as stdin is, so `/proc/self/pagemap` ends the command
/// at 16 MiB, where the oracle fails on its own.
fn read_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    match path {
        None => read_capped(&mut io.stdin, 0).map_err(|_| 1),
        Some(path) => {
            let file = open_mapped(path, io)?;
            if file.metadata().is_ok_and(|meta| meta.len() == 0) {
                return read_capped(file, 0).map_err(|_| 1);
            }
            read_mapped(file).map_err(|_| fail(io, MAP_FAILED))
        }
    }
}

/// Opens an input file, which must be a regular file because the oracle
/// maps it into memory.
fn open_mapped(path: &[u8], io: &mut Io<'_>) -> Result<std::fs::File, u8> {
    let file = std::fs::File::open(opts::path(path))
        .map_err(|error| fail(io, [path, b": ", strerror(&error).as_bytes()].concat()))?;
    if file.metadata().is_ok_and(|meta| meta.is_file()) {
        Ok(file)
    } else {
        Err(fail(io, MAP_FAILED))
    }
}

/// A signature as `dgst` prints it: raw bytes, or with `-hex` a line
/// labelled with the key's algorithm and the input's name, its bytes
/// joined by `:` for `-c`, or `hex *name` for `-r`.
fn render(signature: &[u8], format: Format, label: &str, name: &[u8]) -> Vec<u8> {
    if format.binary != Some(false) {
        return signature.to_vec();
    }
    let mut text = Vec::with_capacity(signature.len() * 3 + name.len() * 2 + label.len() + 8);
    let (escape, coreutils) = coreutils_name(name);
    if format.style == Style::Coreutils {
        text.extend_from_slice(escape);
    } else {
        text.extend_from_slice(label.as_bytes());
        text.push(b'(');
        text.extend_from_slice(name);
        text.extend_from_slice(b")= ");
    }
    for (index, &byte) in signature.iter().enumerate() {
        if format.style == Style::Colons && index > 0 {
            text.push(b':');
        }
        text.extend_from_slice(&hex_pair(byte));
    }
    if format.style == Style::Coreutils {
        text.extend_from_slice(b" *");
        text.extend_from_slice(&coreutils);
    }
    text.push(b'\n');
    text
}

#[cfg(test)]
mod tests {
    use super::{Format, Style, render};

    #[test]
    fn a_signature_prints_raw_unless_hex_came_last() {
        let raw = Format::default();
        assert_eq!(render(&[0xab, 0x01], raw, "ML-DSA-44", b"m"), [0xab, 0x01]);
        let hex = Format {
            binary: Some(false),
            style: Style::Colons,
        };
        assert_eq!(
            render(&[0xab, 0x01], hex, "ML-DSA-44", b"m"),
            b"ML-DSA-44(m)= ab:01\n"
        );
        let coreutils = Format {
            binary: Some(false),
            style: Style::Coreutils,
        };
        assert_eq!(render(&[0xab], coreutils, "", b"stdin"), b"ab *stdin\n");
    }

    /// A signature file is read only as far as the key's longest
    /// signature, as 4.1.1 reads it: a signature followed by bytes past 16
    /// MiB verifies, and a FIFO of zeros gives zeros that do not, its
    /// writer stopped once the read ends.
    #[test]
    fn a_signature_file_is_read_to_the_keys_longest_signature() {
        use crate::commands::testing::run;
        use crate::keys::file::flood;

        const KEYS: &str = "../../rust/app-cases/files/keys";
        let (public, msg) = (format!("{KEYS}/ED25519.pub"), format!("{KEYS}/msg.txt"));
        let signature = std::fs::read(format!("{KEYS}/ED25519.sig")).expect("fixture");
        let verify = |file: &str| run(&["dgst", "-verify", &public, "-signature", file, &msg], b"");
        let big = flood::oversized("dgst-signature", &signature);
        assert_eq!(
            verify(&big.name()),
            (0, "Verified OK\n".to_string(), String::new())
        );
        #[cfg(unix)]
        {
            let (fifo, writer) = flood::fifo("dgst-signature-fifo");
            assert_eq!(
                verify(&fifo.name()),
                (1, "Verification failure\n".to_string(), String::new())
            );
            flood::assert_stopped(writer);
        }
    }

    /// An algorithm that signs the message itself takes stdin up to 16 MiB,
    /// and past that ends with only the oracle's error stack, as 4.1.1
    /// does; one that signs a digest hashes stdin however long it is.
    #[test]
    fn stdin_is_bounded_only_where_the_message_is_signed_whole() {
        use crate::keys::file::flood::{self, FLOOD, TAKEN};

        const KEYS: &str = "../../rust/app-cases/files/keys";
        let (code, out, err, taken) =
            flood::run(&["dgst", "-sign", &format!("{KEYS}/ED25519.pem")]);
        assert_eq!((code, out.as_str(), err.as_str()), (1, "", ""));
        assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        let (code, out, err, taken) = flood::run(&[
            "dgst",
            "-sha256",
            "-sign",
            &format!("{KEYS}/P-256.pem"),
            "-hex",
        ]);
        assert_eq!((code, err.as_str(), taken), (0, "", FLOOD));
        assert!(out.starts_with("SHA2-256(stdin)= "), "{out}");
    }
}
