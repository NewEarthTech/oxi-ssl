//! `pkeyutl`: sign, verify, recover, encrypt, decrypt, encapsulate,
//! decapsulate, and derive with a key, or derive with a KDF
//! (openssl-pkeyutl(1)).
//!
//! The command line is read whole into a [`PkeyutlRequest`] and checked as
//! the oracle checks it before the key is read. Then, in the oracle's
//! order: the key is loaded and matched to the operation, the `-pkeyopt`
//! and `-pkeyopt_passin` values set, the signature-file options checked,
//! the input, output, and secret files opened, the signature read, and the
//! operation run. `-asn1parse` prints the output as `asn1parse -i -dump`
//! does, and wins over `-hexdump`; neither touches a decapsulated secret.
//!
//! Signing and verifying read the whole input in one shot, as the oracle
//! does, so the input must be a regular file. ML-DSA and SLH-DSA sign the
//! message itself; there is no prehash. ECDSA and RSA sign a digest: the
//! input is that digest, at most 64 bytes, or with `-rawin` or `-digest`
//! the message, which streams through SHA-256 or the digest named first.
//! An RSA key signs with PKCS#1 v1.5 or PSS as `-pkeyopt` sets it
//! ([`crate::keys::signature`]), and `-verifyrecover` gives what its
//! signature holds. `-rev` reverses the input of an operation that does
//! not read it raw. An RSA key encrypts and decrypts with PKCS#1 v1.5 or
//! OAEP ([`rsa`]) and encapsulates with RSASVE. `-derive` agrees a secret
//! with X25519, X448, EC, DH, and DHX keys; a DH secret drops its leading
//! zero bytes unless `pad` is set, or goes through the X9.42 KDF
//! ([`kdf`]). `-kdf` derives with HKDF, TLS1-PRF, or scrypt. `-passin`
//! decrypts an encrypted private key, and `-certin` reads the public key
//! of a certificate.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]), and `-provider base` changes nothing. Under a
//! `-propquery` that matches no decoder no key file reads, and under one
//! that matches no algorithm the operation does not start, as in the
//! oracle.
//!
//! `-rand` checks its files and `-writerand` writes fresh random bytes as
//! the command ends ([`RandomState`]), and `-config` is read for its syntax
//! where it comes on the line ([`super::load_config`]).
//!
//! Not here: DHKEM and ECDH's KDFs.

mod kdf;
mod rsa;

use std::io::Read;

use oxi_ssl::hash::{Algorithm, Hasher};
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::params::{self, Providers};
use super::random::{self, RandomState};
use super::{hexdump, strerror, usage_error};
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{
    Access, Input, KeySource, Output, create_output, open_input, read_capped,
    read_input as read_whole, read_mapped,
};
use crate::keys::pass::{self, PASSWORD_FAILURE};
use crate::keys::signature::{self, SignatureParams};
use crate::keys::table::{KeyType, Operation};
use crate::keys::{split_pkeyopt, text_or_hex};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value, integer};

pub(super) const SPEC: Spec = Spec {
    command: "pkeyutl",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("sign", "Sign input data with private key"),
        Entry::flag("verify", "Verify with public key"),
        Entry::flag("encrypt", "Encrypt input data with public key"),
        Entry::flag("decrypt", "Decrypt input data with private key"),
        Entry::flag(
            "derive",
            "Derive shared secret from own and peer (EC)DH keys",
        ),
        Entry::flag("decap", "Decapsulate shared secret"),
        Entry::flag("encap", "Encapsulate shared secret"),
        Entry::opt(
            "config",
            Value::InFile,
            "Load a configuration file (this may load modules)",
        ),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file - default stdin"),
        Entry::opt("inkey", Value::Str, "Input key, by default private key"),
        Entry::flag("pubin", "Input key is a public key"),
        Entry::opt("passin", Value::Str, "Input file pass phrase source"),
        Entry::opt(
            "peerkey",
            Value::Str,
            "Peer key file used in key derivation",
        ),
        Entry::opt("peerform", Value::Format, "Peer key format (DER/PEM/P12)"),
        Entry::flag("certin", "Input is a cert with a public key"),
        Entry::flag("rev", "Reverse the order of the input buffer"),
        Entry::opt(
            "sigfile",
            Value::InFile,
            "Signature file (verify operation only)",
        ),
        Entry::opt("keyform", Value::Format, "Private key format (DER/PEM)"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file - default stdout"),
        Entry::opt(
            "secret",
            Value::OutFile,
            "File to store secret on encapsulation",
        ),
        Entry::flag(
            "asn1parse",
            "parse the output as ASN.1 data to check its DER encoding and print errors",
        ),
        Entry::flag("hexdump", "Hex dump output"),
        Entry::flag(
            "verifyrecover",
            "Verify RSA signature, recovering original signature input data",
        ),
        Entry::Section("Signing/Derivation/Encapsulation options"),
        Entry::flag(
            "rawin",
            "Indicate that the signature/verification input data is not yet hashed",
        ),
        Entry::opt(
            "digest",
            Value::Str,
            "The digest algorithm to use for signing/verifying raw input data. Implies -rawin",
        ),
        Entry::opt("pkeyopt", Value::Str, "Public key options as opt:value"),
        Entry::opt(
            "pkeyopt_passin",
            Value::Str,
            "Public key option that is read as a passphrase argument opt:passphrase",
        ),
        Entry::opt("kdf", Value::Str, "Use KDF algorithm"),
        Entry::opt("kdflen", Value::Positive, "KDF algorithm output length"),
        Entry::opt(
            "kemop",
            Value::Str,
            "KEM operation specific to the key algorithm",
        ),
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
    ],
};

/// What `pkeyutl` does. The last one named wins, `-kdf` naming `-derive`;
/// signing is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Op {
    #[default]
    Sign,
    Verify,
    VerifyRecover,
    Encrypt,
    Decrypt,
    Derive,
    Encap,
    Decap,
}

/// What `-inkey` holds: the last of `-pubin` and `-certin` wins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum KeyForm {
    #[default]
    Private,
    Public,
    Certificate,
}

/// A `pkeyutl` command line, read before any work is done.
#[derive(Debug, Default)]
struct PkeyutlRequest<'a> {
    op: Op,
    input: Option<&'a [u8]>,
    inkey: Option<&'a [u8]>,
    keyform: Option<FileFormat>,
    key_form: KeyForm,
    passin: Option<&'a [u8]>,
    peerkey: Option<&'a [u8]>,
    peerform: Option<FileFormat>,
    sigfile: Option<&'a [u8]>,
    out: Option<&'a [u8]>,
    secret: Option<&'a [u8]>,
    hexdump: bool,
    asn1parse: bool,
    rev: bool,
    rawin: bool,
    digest: Option<&'a [u8]>,
    pkeyopts: Vec<&'a [u8]>,
    /// `-pkeyopt_passin` values, set after every `-pkeyopt`.
    passin_opts: Vec<&'a [u8]>,
    kdf: Option<&'a [u8]>,
    kdflen: Option<usize>,
    kemop: Option<&'a [u8]>,
    codecs: KeyCodecs,
    providers: Providers,
    random: RandomState,
}

/// The key the operation runs with.
enum Key {
    Private(PrivateKey),
    Public(PublicKey),
}

impl Key {
    fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Private(key) => key.algorithm(),
            Self::Public(key) => key.algorithm(),
        }
    }

    fn public(&self) -> PublicKey {
        match self {
            Self::Private(key) => key.public_key(),
            Self::Public(key) => key.clone(),
        }
    }
}

/// What the `-pkeyopt` values set, by the kind of operation.
#[derive(Debug)]
enum Params {
    Signature(SignatureParams),
    Cipher(rsa::CipherParams),
    /// The ML-KEM encapsulation message m, for tests: 32 bytes, kept in
    /// the wiped buffer they were decoded into.
    Kem(Option<Zeroizing<Vec<u8>>>),
    /// A DH or DHX agreement's `pad` and X9.42 KDF.
    Agreement(kdf::Agreement),
    None,
}

/// Writes `bytes` to `output` and returns the exit code: `code`, or 1 after
/// saying why the write failed.
fn write(output: &mut Output<'_>, bytes: &[u8], code: u8, io: &mut Io<'_>) -> u8 {
    match output.write_all(bytes, io.stdout) {
        Ok(()) => code,
        Err(error) => output.failed("pkeyutl", &error, io.stderr),
    }
}

/// Writes an operation's output as `-asn1parse` or `-hexdump` asks, or as
/// it is, and returns the exit code. A failed parse is printed and does
/// not fail the command.
fn write_output(
    request: &PkeyutlRequest<'_>,
    output: &mut Output<'_>,
    bytes: &[u8],
    io: &mut Io<'_>,
) -> u8 {
    if request.asn1parse {
        let mut text = Vec::new();
        super::asn1parse::indented_dump(bytes, &mut text);
        write(output, &text, 0, io)
    } else if request.hexdump {
        let dump = hexdump(bytes, 0);
        write(output, dump.as_bytes(), 0, io)
    } else {
        write(output, bytes, 0, io)
    }
}

/// The longest input ECDSA and RSA take as a digest without `-rawin`, the
/// longest digest the oracle knows.
const MAX_DIGEST_LEN: usize = 64;

/// The longest answer a `-pkeyopt_passin` prompt takes, as both oracles
/// take it (found by bisection): a longer one is refused.
const PROMPT_MAX: usize = 4095;

const ONESHOT_NOT_A_FILE: &str = "Error: failed to use memory-mapped file";
const OPERATION_ERROR: &str = "Public Key operation error";
const KDF_FAILED: &str = "Key derivation failed";
const INIT_FAILED: &str = "pkeyutl: Error initializing context";

/// Runs `pkeyutl`.
/// Runs `pkeyutl`. `-writerand` is written as it ends, however it ends.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut request = PkeyutlRequest::default();
    let code = match parse(args, &mut request, io).and_then(|()| operate(&request, io)) {
        Ok(code) | Err(code) => code,
    };
    request
        .random
        .finish_from(request.providers.has_default(), code, io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("pkeyutl", &SPEC, error, io)
}

/// Reads the command line into `request`, loading `-config` where it
/// comes, as the oracle does, and the `-rand` files once the line is read,
/// before the options are checked against each other.
fn parse<'a>(
    args: &'a [Vec<u8>],
    request: &mut PkeyutlRequest<'a>,
    io: &mut Io<'_>,
) -> Result<(), u8> {
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => {
                return Err(fail(&ParseError::Unknown(name.to_vec()), io));
            }
            Err(error) => return Err(fail(&error, io)),
        };
        if request.random.take(opt, value) {
            continue;
        }
        let value = value.unwrap_or_default();
        match opt {
            "config" => super::load_config(SPEC.command, value, io)?,
            "sign" => request.op = Op::Sign,
            "verify" => request.op = Op::Verify,
            "verifyrecover" => request.op = Op::VerifyRecover,
            "encrypt" => request.op = Op::Encrypt,
            "decrypt" => request.op = Op::Decrypt,
            "derive" => request.op = Op::Derive,
            "encap" => request.op = Op::Encap,
            "decap" => request.op = Op::Decap,
            "in" => request.input = Some(value),
            "inkey" => request.inkey = Some(value),
            "keyform" => request.keyform = FileFormat::parse(value).ok(),
            "pubin" => request.key_form = KeyForm::Public,
            "certin" => request.key_form = KeyForm::Certificate,
            "passin" => request.passin = Some(value),
            "peerkey" => request.peerkey = Some(value),
            "peerform" => request.peerform = FileFormat::parse(value).ok(),
            "sigfile" => request.sigfile = Some(value),
            "out" => request.out = Some(value),
            "secret" => request.secret = Some(value),
            "hexdump" => request.hexdump = true,
            "asn1parse" => request.asn1parse = true,
            "rev" => request.rev = true,
            "rawin" => request.rawin = true,
            "digest" => request.digest = Some(value),
            "pkeyopt" => request.pkeyopts.push(value),
            "pkeyopt_passin" => request.passin_opts.push(value),
            "kdf" => {
                request.kdf = Some(value);
                request.op = Op::Derive;
            }
            "kdflen" => {
                // The table checked that it is a positive 32-bit number.
                let len = integer(value).map_err(|error| fail(&error, io))?;
                request.kdflen = usize::try_from(len).ok();
            }
            "kemop" => request.kemop = Some(value),
            "provider" | "propquery" | "provider-path" => {
                request.providers.take(SPEC.command, opt, value, io)?;
                if opt == "propquery" {
                    request.codecs.propquery(value);
                }
            }
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "pkeyutl: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        return Err(fail(&ParseError::Extra(param.to_vec()), io));
    }
    request.codecs.providers(&request.providers);
    request
        .random
        .load_into(request.providers.has_default(), io)?;
    let usage = if request.kdf.is_some() && request.kdflen.is_none() {
        Some("no KDF length given (-kdflen parameter).")
    } else if request.kdf.is_none() && request.inkey.is_none() {
        Some("no private key given (-inkey parameter).")
    } else if request.peerkey.is_some() && request.op != Op::Derive {
        Some("-peerkey option not allowed without -derive.")
    } else if request.kdf.is_none() && request.peerkey.is_none() && request.op == Op::Derive {
        Some("missing -peerkey option for -derive operation.")
    } else if (request.rawin || request.digest.is_some())
        && !matches!(request.op, Op::Sign | Op::Verify)
    {
        Some("-digest and -rawin can only be used with -sign or -verify")
    } else {
        None
    };
    if let Some(line) = usage {
        return Err(fail(&ParseError::Usage(line), io));
    }
    Ok(())
}

fn operate(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    if let Some(name) = request.kdf {
        return derive_kdf(request, name, io);
    }
    let key = load_key(request, io)?;
    let algorithm = key.algorithm();
    if request.op == Op::VerifyRecover && algorithm != KeyAlgorithm::Rsa {
        let _ = writeln!(
            io.stderr,
            "pkeyutl: -verifyrecover can be used only with RSA"
        );
        return Err(1);
    }
    if !usable(request, &key) || !request.providers.fetch() {
        let _ = writeln!(io.stderr, "{INIT_FAILED}");
        return Err(1);
    }
    if request.digest.is_some() && signs_message(algorithm) {
        let _ = writeln!(
            io.stderr,
            "pkeyutl: -digest (prehash) is not supported with {}",
            algorithm.name()
        );
        return Err(1);
    }
    let raw_input = request.rawin || request.digest.is_some() || signs_message(algorithm);
    if request.rev && matches!(request.op, Op::Sign | Op::Verify) && raw_input {
        return Err(fail(
            &ParseError::Usage("-rev cannot be used with raw input"),
            io,
        ));
    }
    let mut signature_params = match request.op {
        Op::VerifyRecover => SignatureParams::for_recovery(&key.public()),
        op => SignatureParams::for_key(&key.public(), op == Op::Verify),
    };
    // ECDSA and RSA sign a digest. With -rawin or -digest the input is the
    // message, which is digested first, with SHA-256, or the digest an
    // RSA-PSS key is restricted to, unless -digest names another, which
    // such a key refuses.
    let prehash = if signs_digest(algorithm) && (request.rawin || request.digest.is_some()) {
        let named = match request.digest {
            Some(name) => std::str::from_utf8(name)
                .ok()
                .and_then(Algorithm::from_name),
            None => Some(signature_params.default_digest()),
        };
        let hash = named.filter(|hash| !hash.is_xof());
        if hash
            .and_then(|hash| signature_params.prehashed(hash))
            .is_none()
        {
            let _ = writeln!(io.stderr, "{INIT_FAILED}");
            return Err(1);
        }
        hash
    } else {
        None
    };
    let peer = match request.peerkey {
        Some(path) if request.op == Op::Derive => Some(load_peer(request, path, &key, io)?),
        _ => None,
    };
    let mut params = pkeyopt_params(request.op, algorithm, signature_params, &request.pkeyopts)
        .map_err(|opt| {
            say!(io.stderr, "pkeyutl: Can't set parameter \"", opt, "\":");
            1u8
        })?;
    set_passin_opts(request, io, |name, value| {
        set_param(&mut params, request.op, algorithm, name, value)
    })?;
    check_sigfile(request, io)?;
    let input = match request.op {
        Op::Encap | Op::Derive => None,
        _ => Some(open_input(request.input, io).map_err(|_| 1u8)?),
    };
    match request.op {
        Op::Encap => encap(request, &key, &params, io),
        Op::Decap => decap(request, &key, input, io),
        Op::Sign | Op::Verify => {
            let mut sink = open_sink(request.out, Access::Public, None, io)?;
            let signature = match request.sigfile {
                Some(path) => Some(read_signature(path, io)?),
                None => None,
            };
            let Params::Signature(params) = params else {
                return Err(1);
            };
            // ECDSA and RSA read their input as a stream, as a digest
            // made already; the others read it in one shot.
            let message = match prehash {
                Some(hash) => digest_input(input, hash, io),
                None if signs_digest(algorithm) => read_input(input, io).map(|mut input| {
                    if request.rev {
                        input.reverse();
                    }
                    input
                }),
                None => read_oneshot(input),
            };
            if let Ok(message) = &message
                && prehash.is_none()
                && signs_digest(algorithm)
                && message.len() > MAX_DIGEST_LEN
            {
                let _ = writeln!(
                    io.stderr,
                    "Error: The non-raw input data length {} is too long - max supported hashed size is {MAX_DIGEST_LEN}",
                    message.len()
                );
                return Err(1);
            }
            match signature {
                Some(signature) => Ok(verify(&key, &params, message, &signature, &mut sink, io)),
                None => sign(request, &key, &params, message, &mut sink, io),
            }
        }
        Op::VerifyRecover | Op::Encrypt | Op::Decrypt => {
            // A decrypted message is usually a key, so it goes to a file
            // only its owner reads, as a shared secret does; the oracle's
            // is 0644 under umask 022.
            let access = if request.op == Op::Decrypt {
                Access::Private
            } else {
                Access::Public
            };
            let mut sink = open_sink(request.out, access, None, io)?;
            let mut data = read_input(input, io).map_err(|line| {
                let _ = writeln!(io.stderr, "{line}");
                1u8
            })?;
            if request.rev {
                data.reverse();
            }
            let result = match (request.op, &params, &key) {
                (Op::VerifyRecover, Params::Signature(params), key) => {
                    signature::recover(&key.public(), params, &data).map(Zeroizing::new)
                }
                (Op::Encrypt, Params::Cipher(params), key) => key
                    .public()
                    .rsa_encryption_key()
                    .and_then(|public| rsa::encrypt(public, params, &data, &mut SystemRng))
                    .map(Zeroizing::new),
                (Op::Decrypt, Params::Cipher(params), Key::Private(key)) => key
                    .rsa_decryption_key()
                    .and_then(|private| rsa::decrypt(private, params, &data, &mut SystemRng)),
                _ => None,
            };
            let Some(result) = result else {
                let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
                return Err(1);
            };
            Ok(write_output(request, &mut sink, &result, io))
        }
        Op::Derive => {
            // A shared secret goes to a file only its owner reads, as the
            // key writers' files do; the oracle's is 0644 under umask 022.
            let mut sink = open_sink(request.out, Access::Private, None, io)?;
            let agreement = match &params {
                Params::Agreement(agreement) => Some(agreement),
                _ => None,
            };
            let pad = agreement.is_some_and(|agreement| agreement.pad);
            let kdf = agreement.is_some_and(|agreement| agreement.kdf_len().is_some());
            // The X9.42 KDF takes the secret padded to the length of p.
            let shared = match (&key, &peer) {
                (Key::Private(key), Some(peer)) => derive(key, peer, pad || kdf),
                _ => None,
            };
            let Some(shared) = shared else {
                let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
                return Err(1);
            };
            let bytes = match agreement.map(|agreement| agreement.derive(&shared)) {
                Some(kdf::Agreed::Derived(Some(derived))) => derived,
                Some(kdf::Agreed::Derived(None)) => {
                    let _ = writeln!(io.stderr, "{KDF_FAILED}");
                    return Err(1);
                }
                Some(kdf::Agreed::Secret) | None => shared,
            };
            Ok(write_output(request, &mut sink, &bytes, io))
        }
    }
}

/// Whether the key takes part in the operation: RSA keys alone encrypt and
/// decrypt, and encapsulate with RSASVE besides ML-KEM's KEM; `-kemop`
/// must name RSASVE for an RSA key, and a public key decapsulates nothing
/// but RSA's, which then fails at the operation.
fn usable(request: &PkeyutlRequest<'_>, key: &Key) -> bool {
    let algorithm = key.algorithm();
    let table = |operation| KeyType::of(algorithm).is_some_and(|row| row.can(operation));
    let rsa = algorithm == KeyAlgorithm::Rsa;
    match request.op {
        Op::Encrypt | Op::Decrypt => rsa,
        Op::Encap | Op::Decap if rsa => request
            .kemop
            .is_none_or(|kemop| kemop.eq_ignore_ascii_case(b"RSASVE")),
        Op::Decap => table(Operation::Kem) && matches!(key, Key::Private(_)),
        Op::Encap => table(Operation::Kem),
        Op::Sign | Op::Verify | Op::VerifyRecover => table(Operation::Sign),
        Op::Derive => table(Operation::Derive),
    }
}

/// Fails when a signature file is given to an operation other than
/// `-verify`, or is missing from it.
fn check_sigfile(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Result<(), u8> {
    match (request.op, request.sigfile) {
        (Op::Verify, None) => {
            let _ = writeln!(io.stderr, "pkeyutl: No signature file specified for verify");
            Err(1)
        }
        (Op::Verify, Some(_)) | (_, None) => Ok(()),
        (_, Some(_)) => {
            let _ = writeln!(
                io.stderr,
                "pkeyutl: Signature file specified for non verify"
            );
            Err(1)
        }
    }
}

/// Sets each `-pkeyopt_passin OPT[:SOURCE]` with `set`: the value from
/// the passphrase source, or from a prompt without one. A source that
/// gives nothing says why, then `failed to get 'OPT'`; a prompt that gets
/// no answer says `entry failed`; a value refused names the option alone.
fn set_passin_opts(
    request: &PkeyutlRequest<'_>,
    io: &mut Io<'_>,
    mut set: impl FnMut(&[u8], &[u8]) -> Option<()>,
) -> Result<(), u8> {
    for &opt in &request.passin_opts {
        let (name, source) = split_pkeyopt(opt);
        let value = match source {
            Some(source) => {
                let failure = format!("failed to get '{}'", String::from_utf8_lossy(name));
                pass::fetch("pkeyutl", Some(source), None, &failure, io)
                    .map_err(|_| 1u8)?
                    .input
                    .unwrap_or_default()
            }
            None => {
                let prompt = [&b"Enter "[..], name, b": "].concat();
                let answer =
                    pass::prompt_verified(&prompt, false, PROMPT_MAX, "-pkeyopt_passin", io);
                let Some(answer) = answer else {
                    let _ = writeln!(io.stderr, "entry failed");
                    return Err(1);
                };
                answer
            }
        };
        if set(name, &value).is_none() {
            say!(io.stderr, "pkeyutl: Can't set parameter \"", name, "\":");
            return Err(1);
        }
    }
    Ok(())
}

/// Derives with the KDF `-kdf` names. As the oracle orders it: a public
/// key or certificate read, the KDF looked up, a `-peerkey` read and
/// refused, the `-pkeyopt` values set, the output opened, and the key
/// derived.
fn derive_kdf(request: &PkeyutlRequest<'_>, name: &[u8], io: &mut Io<'_>) -> Result<u8, u8> {
    match request.op {
        Op::Encrypt | Op::Decrypt | Op::Decap => {
            let _ = writeln!(io.stderr, "{INIT_FAILED}");
            return Err(1);
        }
        Op::VerifyRecover => {
            let _ = writeln!(
                io.stderr,
                "pkeyutl: -verifyrecover can be used only with RSA"
            );
            return Err(1);
        }
        Op::Derive | Op::Sign | Op::Verify | Op::Encap => {}
    }
    // A public key or certificate, which the KDF does not use, is read
    // first; one named by no file is not looked for.
    if request.key_form != KeyForm::Private || request.op == Op::Encap {
        if request.inkey.is_none() && request.key_form != KeyForm::Certificate {
            let _ = writeln!(
                io.stderr,
                "No filename or uri specified for loading\n private key of public key"
            );
            let _ = writeln!(io.stderr, "pkeyutl: Error loading key");
            return Err(1);
        }
        read_key(request, io)?;
        if request.op == Op::Encap {
            let _ = writeln!(io.stderr, "{INIT_FAILED}");
            return Err(1);
        }
    }
    let mut context = match kdf::lookup(name) {
        kdf::Lookup::Found(context) if request.providers.fetch() => context,
        kdf::Lookup::Found(_) | kdf::Lookup::Unsupported => {
            let _ = writeln!(io.stderr, "{INIT_FAILED}");
            return Err(1);
        }
        kdf::Lookup::Unknown => {
            say!(io.stderr, "The given KDF \"", name, "\" is unknown.");
            let _ = writeln!(io.stderr, "{INIT_FAILED}");
            return Err(1);
        }
    };
    if let Some(path) = request.peerkey {
        let peer = read_peer(request, path, io)?;
        let own = context.type_name();
        if peer.algorithm().name() != own {
            let _ = writeln!(
                io.stderr,
                "Type of peer public key: {} does not match type of private key: {own}",
                peer.algorithm().name()
            );
            return Err(peer_setup_failed(io));
        }
        if matches!(context, kdf::Context::KeylessDh(..)) {
            return Err(peer_setup_failed(io));
        }
    }
    for &opt in &request.pkeyopts {
        let (name, value) = split_pkeyopt(opt);
        if value.and_then(|value| context.set(name, value)).is_none() {
            say!(io.stderr, "pkeyutl: Can't set parameter \"", opt, "\":");
            return Err(1);
        }
    }
    set_passin_opts(request, io, |name, value| context.set(name, value))?;
    check_sigfile(request, io)?;
    // A derived key is private, as a shared secret is.
    let mut sink = open_sink(request.out, Access::Private, None, io)?;
    let Some(derived) = request.kdflen.and_then(|len| context.derive(len)) else {
        let _ = writeln!(io.stderr, "{KDF_FAILED}");
        return Err(1);
    };
    Ok(write_output(request, &mut sink, &derived, io))
}

/// Whether keys of `algorithm` sign a digest, which `-rawin` and `-digest`
/// make from the input.
fn signs_digest(algorithm: KeyAlgorithm) -> bool {
    matches!(
        algorithm,
        KeyAlgorithm::Ec | KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss
    )
}

/// Whether keys of `algorithm` sign the message itself, so `-digest` has
/// nothing to do.
fn signs_message(algorithm: KeyAlgorithm) -> bool {
    matches!(
        algorithm,
        KeyAlgorithm::MlKem(_)
            | KeyAlgorithm::MlDsa(_)
            | KeyAlgorithm::SlhDsa(_)
            | KeyAlgorithm::Ed25519
            | KeyAlgorithm::Ed448
    )
}

fn peer_setup_failed(io: &mut Io<'_>) -> u8 {
    let _ = writeln!(io.stderr, "pkeyutl: Error setting up peer key");
    1
}

/// The `-peerkey` key as it is read, or `Err` after the oracle's lines.
fn read_peer(request: &PkeyutlRequest<'_>, path: &[u8], io: &mut Io<'_>) -> Result<PublicKey, u8> {
    let source = KeySource {
        path: Some(path),
        format: request.peerform,
        description: Some("peer key"),
        passphrase: None,
    };
    source.public_key(&request.codecs, io).map_err(|_| {
        say!(io.stderr, "Error reading peer key ", path);
        peer_setup_failed(io)
    })
}

/// The `-peerkey` key of `-derive`, which must be of the private key's
/// type and, for EC, on its curve.
fn load_peer(
    request: &PkeyutlRequest<'_>,
    path: &[u8],
    key: &Key,
    io: &mut Io<'_>,
) -> Result<PublicKey, u8> {
    let peer = read_peer(request, path, io)?;
    let own = key.public();
    if peer.algorithm() != own.algorithm() {
        let _ = writeln!(
            io.stderr,
            "Type of peer public key: {} does not match type of private key: {}",
            peer.algorithm().name(),
            own.algorithm().name()
        );
        return Err(peer_setup_failed(io));
    }
    if let (PublicKey::Ec { key: peer, .. }, PublicKey::Ec { key: own, .. }) = (&peer, &own)
        && peer.curve() != own.curve()
    {
        return Err(peer_setup_failed(io));
    }
    // DH keys on other parameters: another group, or the same `p` with
    // another `g`.
    if let (Some(peer), Some(own)) = (peer.dh_key(), own.dh_key())
        && (peer.params().p() != own.params().p() || peer.params().g() != own.params().g())
    {
        return Err(peer_setup_failed(io));
    }
    Ok(peer)
}

/// The shared secret of `key` and `peer`, in a buffer wiped on drop. A DH
/// secret loses its leading zero bytes unless `pad`, as the oracle's does.
fn derive(key: &PrivateKey, peer: &PublicKey, pad: bool) -> Option<Zeroizing<Vec<u8>>> {
    let secret = match (key, peer) {
        (PrivateKey::X25519(key), PublicKey::X25519(peer)) => {
            Zeroizing::new(key.diffie_hellman(peer).ok()?.as_bytes().to_vec())
        }
        (PrivateKey::X448(key), PublicKey::X448(peer)) => {
            Zeroizing::new(key.diffie_hellman(peer).ok()?.as_bytes().to_vec())
        }
        (PrivateKey::Ec { key, .. }, PublicKey::Ec { key: peer, .. }) => {
            Zeroizing::new(key.diffie_hellman(peer).ok()?.as_bytes().to_vec())
        }
        (PrivateKey::Dh(_) | PrivateKey::Dhx(_), PublicKey::Dh(_) | PublicKey::Dhx(_)) => {
            let (key, peer) = (key.dh_key()?, peer.dh_key()?);
            let secret = if pad {
                key.diffie_hellman(peer)
            } else {
                key.diffie_hellman_unpadded(peer)
            };
            Zeroizing::new(secret.ok()?.as_bytes().to_vec())
        }
        _ => return None,
    };
    Some(secret)
}

/// The `-inkey` key: private unless `-pubin`, `-certin`, or `-encap`
/// asks for the public one, which `-certin` reads from a certificate.
fn load_key(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Result<Key, u8> {
    let needs_private = matches!(request.op, Op::Sign | Op::Derive | Op::Decrypt);
    if needs_private && request.key_form != KeyForm::Private {
        let _ = writeln!(io.stderr, "A private key is needed for this operation");
        let _ = writeln!(io.stderr, "pkeyutl: Error loading key");
        return Err(1);
    }
    read_key(request, io)
}

/// The `-inkey` key as `-pubin`, `-certin`, and `-encap` ask for it, or
/// `Err` after the oracle's lines.
fn read_key(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Result<Key, u8> {
    let loading_failed = |io: &mut Io<'_>| {
        let _ = writeln!(io.stderr, "pkeyutl: Error loading key");
        1
    };
    let passphrases = pass::fetch("pkeyutl", request.passin, None, PASSWORD_FAILURE, io)
        .map_err(|_| loading_failed(io))?;
    if request.key_form == KeyForm::Certificate {
        return load_certificate_key(request, io).ok_or_else(|| loading_failed(io));
    }
    let public = request.key_form == KeyForm::Public || request.op == Op::Encap;
    // A public key is read without the -passin passphrase, as the oracle
    // reads it: an encrypted private key there is asked for at a prompt.
    let source = KeySource {
        path: request.inkey,
        format: request.keyform,
        description: public.then_some("public key"),
        passphrase: passphrases
            .input
            .as_deref()
            .map(Vec::as_slice)
            .filter(|_| !public),
    };
    let key = if public {
        source.public_key(&request.codecs, io).map(Key::Public)
    } else {
        source.private_key(&request.codecs, io).map(Key::Private)
    };
    key.map_err(|_| loading_failed(io))
}

/// The public key of the `-certin` certificate, PEM or DER as `-keyform`
/// allows, or `None` after the oracle's line.
fn load_certificate_key(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Option<Key> {
    const WHAT: &str = "certificate of Certificate";
    let name = request.inkey.unwrap_or(b"<stdin>");
    if !request.codecs.decodable() {
        say!(
            io.stderr,
            "Could not open file or uri for loading ",
            WHAT,
            " from ",
            name
        );
        return None;
    }
    let bytes = match request.inkey {
        Some(path) => std::fs::File::open(crate::opts::path(path)).and_then(|file| {
            let meta = file.metadata()?;
            if meta.is_dir() {
                return Err(std::io::ErrorKind::IsADirectory.into());
            }
            read_whole(file, meta.len())
        }),
        None => read_whole(&mut io.stdin, 0),
    };
    let undecodable = |io: &mut Io<'_>| {
        say!(io.stderr, "Could not find or decode ", WHAT, " from ", name);
    };
    let bytes = match bytes {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::IsADirectory => {
            undecodable(io);
            return None;
        }
        Err(error) => {
            let reason = if error.kind() == std::io::ErrorKind::PermissionDenied {
                String::new()
            } else {
                format!(": {}", strerror(&error))
            };
            say!(
                io.stderr,
                "Could not open file or uri for loading ",
                WHAT,
                " from ",
                name,
                reason
            );
            return None;
        }
    };
    let format = request.keyform.filter(|format| *format != FileFormat::Any);
    let found = super::x509::certificates_in(&bytes, format);
    let key = found
        .into_iter()
        .next()
        .and_then(|loaded| loaded.certificate.public_key().ok());
    if key.is_none() {
        undecodable(io);
    }
    key.map(Key::Public)
}

/// Applies each `-pkeyopt` in order to the operation `op` on a key of
/// `algorithm`.
///
/// # Errors
///
/// The first value the operation does not take, as typed.
fn pkeyopt_params<'a>(
    op: Op,
    algorithm: KeyAlgorithm,
    signature: SignatureParams,
    pkeyopts: &[&'a [u8]],
) -> Result<Params, &'a [u8]> {
    let dh = matches!(algorithm, KeyAlgorithm::Dh | KeyAlgorithm::Dhx);
    let mut params = match op {
        Op::Sign | Op::Verify | Op::VerifyRecover => Params::Signature(signature),
        Op::Encrypt | Op::Decrypt => Params::Cipher(rsa::CipherParams::default()),
        Op::Encap => Params::Kem(None),
        Op::Derive if dh => Params::Agreement(kdf::Agreement::default()),
        Op::Derive | Op::Decap => Params::None,
    };
    for &opt in pkeyopts {
        let (name, value) = split_pkeyopt(opt);
        let value = value.ok_or(opt)?;
        set_param(&mut params, op, algorithm, name, value).ok_or(opt)?;
    }
    Ok(params)
}

/// Sets one parameter `name` to `value`; `None` when the operation does
/// not take it.
fn set_param(
    params: &mut Params,
    op: Op,
    algorithm: KeyAlgorithm,
    name: &[u8],
    value: &[u8],
) -> Option<()> {
    match (params, algorithm) {
        (Params::Signature(params), algorithm) => params.set(algorithm, name, value),
        (Params::Cipher(params), _) => params.set(name, value),
        (Params::Kem(ikme), KeyAlgorithm::MlKem(_)) => match name {
            b"hexikme" | b"ikme" => text_or_hex(name == b"hexikme", value)
                .filter(|m| m.len() == 32)
                .map(|m| *ikme = Some(m)),
            _ => None,
        },
        (Params::Agreement(agreement), _) => agreement.set(name, value),
        // RSA's KEM takes its one operation by name, in any case.
        (Params::Kem(_) | Params::None, KeyAlgorithm::Rsa)
            if matches!(op, Op::Encap | Op::Decap) && name == b"operation" =>
        {
            value.eq_ignore_ascii_case(b"RSASVE").then_some(())
        }
        // ML-KEM decapsulation takes the encapsulation entropy and ignores
        // it.
        (Params::None, KeyAlgorithm::MlKem(_)) if op == Op::Decap => match name {
            b"hexikme" | b"ikme" => text_or_hex(name == b"hexikme", value).map(drop),
            _ => None,
        },
        _ => None,
    }
}

/// Opens `-out`, or stdout without it. `command` prefixes the message when
/// the file does not open.
fn open_sink<'p>(
    path: Option<&'p [u8]>,
    access: Access,
    command: Option<&str>,
    io: &mut Io<'_>,
) -> Result<Output<'p>, u8> {
    create_output(path, access, command, io).map_err(|_| 1)
}

/// The signature file, at most [`MAX_INPUT`](crate::stream::MAX_INPUT) bytes:
/// `Can't open signature file F` when it does not open, and `Error reading
/// signature data` when it cannot be read, a folder or a longer file included,
/// as the oracle says for both (it gives up on `/dev/zero` after 36 MB).
fn read_signature(path: &[u8], io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    let Ok(file) = std::fs::File::open(crate::opts::path(path)) else {
        say!(io.stderr, "Can't open signature file ", path);
        return Err(1);
    };
    read_capped(file, 0).map_err(|_| {
        let _ = writeln!(io.stderr, "Error reading signature data");
        1
    })
}

/// The digest under `hash` of the whole input, which streams from a file of
/// any kind or from stdin, or the line the oracle prints when it cannot be
/// read.
fn digest_input(input: Option<Input>, hash: Algorithm, io: &mut Io<'_>) -> Result<Vec<u8>, String> {
    let unreadable = || "Error reading raw input data".to_string();
    let mut file;
    let reader: &mut dyn Read = match input {
        Some(Input::File(opened)) => {
            file = opened;
            &mut file
        }
        Some(Input::Stdin { .. }) | None => &mut io.stdin,
    };
    let mut hasher = Hasher::new(hash);
    let mut buf = vec![0u8; DIGEST_CHUNK];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => hasher.update(buf.get(..read).unwrap_or_default()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(unreadable()),
        }
    }
    let mut digest = vec![0; hash.output_len()];
    hasher
        .finalize_into(&mut digest)
        .map_err(|_| unreadable())?;
    Ok(digest)
}

/// The whole input, at most [`MAX_INPUT`](crate::stream::MAX_INPUT) bytes, from
/// a file of any kind or from stdin, or the line the oracle prints when it
/// cannot be read.
fn read_input(input: Option<Input>, io: &mut Io<'_>) -> Result<Vec<u8>, String> {
    match input {
        Some(Input::File(file)) => read_capped(file, 0),
        Some(Input::Stdin { .. }) | None => read_capped(&mut io.stdin, 0),
    }
    .map_err(|_| "Error reading input Data".to_string())
}

/// How many bytes of raw input are digested at a time.
const DIGEST_CHUNK: usize = 64 * 1024;

/// The whole input of a one-shot signature, or the line the oracle prints
/// when it cannot map it: stdin, or a file that is not a regular file.
fn read_oneshot(input: Option<Input>) -> Result<Vec<u8>, String> {
    let file = match input {
        Some(Input::File(file)) => file,
        Some(Input::Stdin { name }) => {
            return Err(format!(
                "Error: unable to determine size of file '{name}' for oneshot operation"
            ));
        }
        None => return Err(ONESHOT_NOT_A_FILE.to_string()),
    };
    read_mapped(file).map_err(|_| ONESHOT_NOT_A_FILE.to_string())
}

fn sign(
    request: &PkeyutlRequest<'_>,
    key: &Key,
    params: &SignatureParams,
    message: Result<Vec<u8>, String>,
    sink: &mut Output<'_>,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let signature = message
        .map_err(|line| {
            let _ = writeln!(io.stderr, "{line}");
        })
        .ok()
        .and_then(|message| match key {
            Key::Private(key) => signature::sign(key, params, &message),
            Key::Public(_) => None,
        });
    let Some(signature) = signature else {
        let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
        return Err(1);
    };
    Ok(write_output(request, sink, &signature, io))
}

fn verify(
    key: &Key,
    params: &SignatureParams,
    message: Result<Vec<u8>, String>,
    signature: &[u8],
    sink: &mut Output<'_>,
    io: &mut Io<'_>,
) -> u8 {
    let verified = match message {
        Ok(message) => signature::verify(&key.public(), params, &message, signature),
        Err(line) => {
            let _ = writeln!(io.stderr, "{line}");
            false
        }
    };
    let (line, code) = if verified {
        ("Signature Verified Successfully\n", 0)
    } else {
        ("Signature Verification Failure\n", 1)
    };
    write(sink, line.as_bytes(), code, io)
}

fn encap(
    request: &PkeyutlRequest<'_>,
    key: &Key,
    params: &Params,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let mut sink = open_sink(request.out, Access::Public, None, io)?;
    let Some(secret_path) = request.secret else {
        let _ = writeln!(
            io.stderr,
            "KEM-based shared-secret derivation requires the '-secret <file>' option"
        );
        return Err(1);
    };
    let mut secret_file =
        create_output(Some(secret_path), Access::Private, Some("pkeyutl"), io).map_err(|_| 1u8)?;
    let encapsulated = match (key.public(), params) {
        (PublicKey::MlKem(public), Params::Kem(Some(m))) => <&[u8; 32]>::try_from(&m[..])
            .ok()
            .map(|m| public.encapsulate_internal(m))
            .map(|(ciphertext, shared)| (ciphertext, Zeroizing::new(shared.as_bytes().to_vec()))),
        (PublicKey::MlKem(public), _) => public
            .encapsulate(&mut SystemRng)
            .ok()
            .map(|(ciphertext, shared)| (ciphertext, Zeroizing::new(shared.as_bytes().to_vec()))),
        (PublicKey::Rsa(public), _) => public.encapsulate(&mut SystemRng).ok(),
        _ => None,
    };
    let Some((ciphertext, shared)) = encapsulated else {
        let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
        return Err(1);
    };
    let code = write_output(request, &mut sink, &ciphertext, io);
    Ok(code.max(write(&mut secret_file, &shared, 0, io)))
}

fn decap(
    request: &PkeyutlRequest<'_>,
    key: &Key,
    input: Option<Input>,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    if request.out.is_some() && request.secret.is_some() {
        let _ = writeln!(
            io.stderr,
            "pkeyutl: Decapsulation produces only a shared secret and no output. \
             The '-out' option is not applicable."
        );
        return Err(1);
    }
    let mut sink = open_sink(
        request.out.or(request.secret),
        Access::Private,
        Some("pkeyutl"),
        io,
    )?;
    let mut ciphertext = read_input(input, io).map_err(|line| {
        let _ = writeln!(io.stderr, "{line}");
        1u8
    })?;
    if request.rev {
        ciphertext.reverse();
    }
    let shared = match key {
        Key::Private(PrivateKey::MlKem(key)) => key
            .decapsulate(&ciphertext)
            .ok()
            .map(|shared| Zeroizing::new(shared.as_bytes().to_vec())),
        Key::Private(PrivateKey::Rsa(key)) => key.decapsulate(&ciphertext, &mut SystemRng).ok(),
        _ => None,
    };
    let Some(shared) = shared else {
        let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
        return Err(1);
    };
    Ok(write(&mut sink, &shared, 0, io))
}

#[cfg(test)]
mod tests {
    use super::hexdump;
    use crate::commands::testing::run;

    #[test]
    fn hexdump_matches_the_oracle_on_a_short_last_line() {
        let mut bytes = vec![0u8; 16];
        bytes.extend_from_slice(&[0x11, 0x1b, 0x39, 0x4b]);
        let dump = hexdump(&bytes, 0);
        let last = dump.lines().last().unwrap_or_default();
        assert_eq!(
            last,
            "0010 - 11 1b 39 4b                                       ..9K"
        );
        assert!(dump.starts_with("0000 - 00 00 00 00 00 00 00 00-00 00"));
        assert!(hexdump(&[0x41; 8], 0).starts_with("0000 - 41 41 41 41 41 41 41 41-   "));
    }

    #[test]
    fn usage_errors_come_in_the_oracles_order() {
        assert_eq!(
            run(&["pkeyutl", "-peerkey", "x", "-encap"], b"").2,
            "pkeyutl: no private key given (-inkey parameter).\npkeyutl: Use -help for summary.\n"
        );
        assert_eq!(
            run(&["pkeyutl", "-inkey", "k", "-encap", "-rawin"], b"").2,
            "pkeyutl: -digest and -rawin can only be used with -sign or -verify\n\
             pkeyutl: Use -help for summary.\n"
        );
        assert_eq!(
            run(&["pkeyutl", "-kdf", "HKDF", "-rawin"], b"").2,
            "pkeyutl: no KDF length given (-kdflen parameter).\npkeyutl: Use -help for summary.\n"
        );
    }

    /// A `-pkeyopt_passin` prompt takes an answer of 4,095 bytes, all of
    /// them, and refuses a longer one, as both oracles do.
    #[test]
    fn a_prompt_takes_4095_bytes() {
        let derive = |key: &str, stdin: &[u8]| {
            let opt = if key.is_empty() {
                "key".to_string()
            } else {
                format!("key:pass:{key}")
            };
            run(
                &[
                    "pkeyutl",
                    "-kdf",
                    "HKDF",
                    "-kdflen",
                    "8",
                    "-pkeyopt",
                    "md:SHA256",
                    "-pkeyopt_passin",
                    &opt,
                    "-hexdump",
                ],
                stdin,
            )
        };
        let longest = "a".repeat(4095);
        let (code, out, err) = derive("", format!("{longest}\n").as_bytes());
        assert_eq!((code, err.as_str()), (0, "Enter key: \n"));
        assert_eq!(out, derive(&longest, b"").1);
        let (code, out, err) = derive("", format!("{longest}a\n").as_bytes());
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (1, "", "Enter key: \nentry failed\n")
        );
    }

    /// Input that never ends, which the oracle reads until its memory runs
    /// out, is refused after 16 MiB, where it aborted on a 1 GiB allocation.
    #[cfg(unix)]
    #[test]
    fn endless_input_is_refused() {
        let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("keys");
        let rsa = keys.join("RSA.pem").to_string_lossy().into_owned();
        let public = keys.join("RSA.pub").to_string_lossy().into_owned();
        let digest = keys.join("msg.sha256").to_string_lossy().into_owned();
        for op in ["-decap", "-decrypt", "-verifyrecover"] {
            assert_eq!(
                run(&["pkeyutl", op, "-inkey", &rsa, "-in", "/dev/zero"], b""),
                (1, String::new(), "Error reading input Data\n".to_string()),
                "{op}"
            );
        }
        assert_eq!(
            run(
                &[
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    &public,
                    "-in",
                    &digest,
                    "-sigfile",
                    "/dev/zero"
                ],
                b""
            ),
            (
                1,
                String::new(),
                "Error reading signature data\n".to_string()
            )
        );
    }

    #[test]
    fn signing_with_a_public_key_fails_before_loading() {
        for form in ["-pubin", "-certin"] {
            assert_eq!(
                run(&["pkeyutl", "-sign", form, "-inkey", "missing.pem"], b"").2,
                "A private key is needed for this operation\npkeyutl: Error loading key\n"
            );
        }
    }

    /// `-derive`, `-kdf`, `-decap`, and `-decrypt` write their output for
    /// its owner alone, where the oracle writes 0644 under umask 022: a
    /// deliberate difference the corpus, which compares no modes, cannot
    /// hold.
    #[cfg(unix)]
    #[test]
    fn derived_secrets_are_written_for_the_owner_alone() {
        use std::os::unix::fs::PermissionsExt;
        let keys = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("keys");
        let dir = std::env::temp_dir().join(format!("oxi-pkeyutl-derive-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let key = keys.join("X25519.pem").to_string_lossy().into_owned();
        let peer = keys.join("X25519-peer.pub").to_string_lossy().into_owned();
        let rsa = keys.join("RSA.pem").to_string_lossy().into_owned();
        let ciphertext = keys.join("RSA.pkcs1.ct").to_string_lossy().into_owned();
        let encapsulated = keys.join("RSA.sve.ct").to_string_lossy().into_owned();
        for (name, args) in [
            (
                "plain.bin",
                vec!["pkeyutl", "-decrypt", "-inkey", &rsa, "-in", &ciphertext],
            ),
            (
                "secret.bin",
                vec!["pkeyutl", "-decap", "-inkey", &rsa, "-in", &encapsulated],
            ),
            (
                "shared.bin",
                vec!["pkeyutl", "-derive", "-inkey", &key, "-peerkey", &peer],
            ),
            (
                "okm.bin",
                vec![
                    "pkeyutl",
                    "-kdf",
                    "HKDF",
                    "-kdflen",
                    "16",
                    "-pkeyopt",
                    "md:SHA256",
                    "-pkeyopt",
                    "key:k",
                ],
            ),
        ] {
            let out = dir.join(name);
            let out_arg = out.to_string_lossy().into_owned();
            let mut args = args;
            args.extend(["-out", &out_arg]);
            assert_eq!(run(&args, b"").0, 0, "{name}");
            let mode = std::fs::metadata(&out)
                .expect("written")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kdfs_derive_with_their_settings() {
        let (code, out, err) = run(
            &[
                "pkeyutl",
                "-kdf",
                "HKDF",
                "-kdflen",
                "4",
                "-pkeyopt",
                "md:SHA256",
                "-pkeyopt",
                "key:abc",
                "-hexdump",
            ],
            b"",
        );
        assert_eq!((code, err.as_str()), (0, ""));
        assert!(out.starts_with("0000 - 4a f8 29 25"), "{out}");
        let (code, _, err) = run(&["pkeyutl", "-kdf", "Hkdf", "-kdflen", "4"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "The given KDF \"Hkdf\" is unknown.\npkeyutl: Error initializing context\n"
            )
        );
        assert_eq!(
            run(&["pkeyutl", "-kdf", "SHA256", "-kdflen", "4"], b"").2,
            "pkeyutl: Error initializing context\n"
        );
    }

    #[test]
    fn a_passin_option_is_set_after_the_others() {
        let (code, out, err) = run(
            &[
                "pkeyutl",
                "-kdf",
                "HKDF",
                "-kdflen",
                "4",
                "-pkeyopt_passin",
                "key:pass:abc",
                "-pkeyopt",
                "md:SHA256",
                "-hexdump",
            ],
            b"",
        );
        assert_eq!((code, err.as_str()), (0, ""));
        assert!(out.starts_with("0000 - 4a f8 29 25"), "{out}");
        let (code, _, err) = run(
            &[
                "pkeyutl",
                "-kdf",
                "HKDF",
                "-kdflen",
                "4",
                "-pkeyopt_passin",
                "key",
            ],
            b"abc\n",
        );
        assert_eq!(
            (code, err.as_str()),
            (1, "Enter key: \nKey derivation failed\n")
        );
        let (code, _, err) = run(
            &[
                "pkeyutl",
                "-kdf",
                "HKDF",
                "-kdflen",
                "4",
                "-pkeyopt_passin",
                "key",
            ],
            b"",
        );
        assert_eq!((code, err.as_str()), (1, "Enter key: \nentry failed\n"));
        assert_eq!(
            run(
                &[
                    "pkeyutl",
                    "-kdf",
                    "HKDF",
                    "-kdflen",
                    "4",
                    "-pkeyopt_passin",
                    "bogus:pass:x"
                ],
                b""
            )
            .2,
            "pkeyutl: Can't set parameter \"bogus\":\n"
        );
    }
}
