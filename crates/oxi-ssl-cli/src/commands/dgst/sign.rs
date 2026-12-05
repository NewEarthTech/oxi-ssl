//! `dgst -sign`, `-verify`, and `-prverify`: sign one input, or verify its
//! signature, with an ML-DSA or SLH-DSA key (openssl-dgst(1)).
//!
//! These keys sign the message itself, so no digest may be named; the
//! oracle then refuses the key with `Error setting context`. So do
//! Ed25519 and Ed448. ECDSA signs a digest, which oxi-ssl does not compute
//! here yet, so an EC key is refused the same way. The checks
//! run in the oracle's order: the missing `-signature`, the `-out` file, a
//! MAC given too, the key, the digest, each `-sigopt`, `-xoflen`, the
//! signature file, and the input, which must be stdin or a regular file.
//! A signature prints raw unless `-hex` came after any `-binary`.

use std::io::{Read, Write};

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};

use super::{Format, Options, Style, create, hex_pair, strerror};
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::KeySource;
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
    /// A digest was named, by an option or by the command's name.
    digest: bool,
    /// `-hmac`, its kin, or `-mac` came too.
    mac: bool,
    xoflen: bool,
    out: Option<&'a [u8]>,
    /// The one input file; stdin without it.
    file: Option<&'a [u8]>,
    format: Format,
}

impl<'a> SignRequest<'a> {
    /// The request `options` make with the key file `key`. `digest` says
    /// whether a digest was named.
    pub(super) fn new(options: &'a Options<'a>, key: &'a [u8], digest: bool) -> Self {
        Self {
            key,
            public_key: options.public_key,
            verify: options.verify,
            keyform: options.keyform,
            signature: options.signature,
            sigopts: &options.sigopts,
            digest,
            mac: options.hmac.is_some() || options.mac.is_some(),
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
    let mut out = match request.out {
        Some(path) => Some(create(path, io).ok_or(1u8)?),
        None => None,
    };
    if request.mac {
        return Err(fail(io, "MAC and signing key cannot both be specified"));
    }
    let key = load_key(request, io)?;
    let algorithm = match &key {
        Key::Private(key) => key.algorithm(),
        Key::Public(key) => key.algorithm(),
    };
    // ECDSA signs a digest, which this command does not compute yet.
    let signs = KeyType::of(algorithm).is_some_and(|row| row.can(Operation::Sign))
        && algorithm != KeyAlgorithm::Ec;
    if request.digest || !signs {
        return Err(fail(io, "Error setting context"));
    }
    let mut params = SignatureParams::default();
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
        Some(path) => Some(read_signature(path, io)?),
        None => None,
    };
    let message = read_input(request.file, io)?;
    let name = request.file.unwrap_or(b"stdin");
    let result = match (key, signature) {
        (key, Some(signature)) if request.verify => {
            let public = match key {
                Key::Private(key) => key.public_key(),
                Key::Public(key) => key,
            };
            let verified = signature::verify(&public, &params, &message, &signature);
            let line: &[u8] = if verified {
                b"Verified OK\n"
            } else {
                b"Verification failure\n"
            };
            write_out(out.as_mut(), line, io).map(|()| u8::from(!verified))
        }
        (_, Some(_)) => return Err(fail(io, "Error verifying data")),
        (Key::Private(key), None) => {
            let Some(signed) = signature::sign(&key, &params, &message) else {
                return Err(fail(io, "Error signing data"));
            };
            let label = if request.file.is_some() {
                algorithm.name()
            } else {
                ""
            };
            let text = render(&signed, request.format, label, name);
            write_out(out.as_mut(), &text, io).map(|()| 0)
        }
        (Key::Public(_), None) => return Err(fail(io, "Error signing data")),
    };
    Ok(result.unwrap_or(1))
}

/// Prints `line` on stderr and returns the exit code 1.
fn fail(io: &mut Io<'_>, line: impl AsRef<[u8]>) -> u8 {
    say!(io.stderr, line);
    1
}

/// Writes `bytes` to the `-out` file, or to stdout without one.
fn write_out(
    file: Option<&mut std::fs::File>,
    bytes: &[u8],
    io: &mut Io<'_>,
) -> std::io::Result<()> {
    match file {
        Some(file) => file.write_all(bytes),
        None => io.stdout.write_all(bytes),
    }
}

fn load_key(request: &SignRequest<'_>, io: &mut Io<'_>) -> Result<Key, u8> {
    let source = KeySource {
        path: Some(request.key),
        format: request.keyform,
        description: request.public_key.then_some("public key"),
    };
    let codecs = KeyCodecs::default();
    let key = if request.public_key {
        source.public_key(&codecs, io).map(Key::Public)
    } else {
        source.private_key(&codecs, io).map(Key::Private)
    };
    key.map_err(|_| 1)
}

/// The `-signature` file. The oracle tells a file that does not open from
/// one it cannot read, and an empty file is one it cannot read.
fn read_signature(path: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    let mut file = std::fs::File::open(opts::path(path))
        .map_err(|_| fail(io, [b"Error opening signature file ", path].concat()))?;
    let mut signature = Vec::new();
    match file.read_to_end(&mut signature) {
        Ok(read) if read > 0 => Ok(signature),
        _ => Err(fail(io, [b"Error reading signature file ", path].concat())),
    }
}

/// The whole input: stdin, or a file, which must be a regular file because
/// the oracle maps it into memory.
fn read_input(path: Option<&[u8]>, io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    let mut message = Vec::new();
    let Some(path) = path else {
        return io
            .stdin
            .read_to_end(&mut message)
            .map(|_| message)
            .map_err(|_| fail(io, "Read error in stdin"));
    };
    let mut file = std::fs::File::open(opts::path(path))
        .map_err(|error| fail(io, [path, b": ", strerror(&error).as_bytes()].concat()))?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) || file.read_to_end(&mut message).is_err()
    {
        return Err(fail(io, "Error: failed to use memory-mapped file"));
    }
    Ok(message)
}

/// A signature as `dgst` prints it: raw bytes, or with `-hex` a line
/// labelled with the key's algorithm and the input's name, its bytes
/// joined by `:` for `-c`, or `hex *name` for `-r`.
fn render(signature: &[u8], format: Format, label: &str, name: &[u8]) -> Vec<u8> {
    if format.binary != Some(false) {
        return signature.to_vec();
    }
    let mut text = Vec::with_capacity(signature.len() * 3 + name.len() + label.len() + 8);
    if format.style != Style::Coreutils {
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
        text.extend_from_slice(name);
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
}
