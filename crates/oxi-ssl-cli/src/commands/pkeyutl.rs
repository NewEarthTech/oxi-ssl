//! `pkeyutl`: sign, verify, encapsulate, decapsulate, and derive with a
//! key (openssl-pkeyutl(1)).
//!
//! The command line is read whole into a [`PkeyutlRequest`] and checked as
//! the oracle checks it before the key is read. Then, in the oracle's
//! order: the key is loaded and matched to the operation, the `-pkeyopt`
//! values set, the signature-file options checked, the input, output, and
//! secret files opened, the signature read, and the operation run.
//!
//! Signing and verifying read the whole input in one shot, as the oracle
//! does, so the input must be a regular file. ML-DSA and SLH-DSA sign the
//! message itself; there is no prehash.
//!
//! Not here: RSA (`-encrypt`, `-decrypt`, `-verifyrecover`), `-rev`,
//! `-asn1parse`, `-kdf`, `-kdflen`, `-kemop`, `-certin`, the pass-phrase
//! options, and the provider and random-state options other than
//! `-provparam`.

use std::io::{Read, Write};

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl::rand::{Rng, SystemRng};
use zeroize::Zeroizing;

use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, KeySource, create_output, open_input, read_secret};
use crate::keys::table::{KeyType, Operation};
use crate::keys::{int_value, split_pkeyopt, switch, text_or_hex};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

const SPEC: Spec = Spec {
    command: "pkeyutl",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("sign", "Sign input data with private key"),
        Entry::flag("verify", "Verify with public key"),
        Entry::flag(
            "derive",
            "Derive shared secret from own and peer (EC)DH keys",
        ),
        Entry::flag("decap", "Decapsulate shared secret"),
        Entry::flag("encap", "Encapsulate shared secret"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file - default stdin"),
        Entry::opt("inkey", Value::Str, "Input key, by default private key"),
        Entry::flag("pubin", "Input key is a public key"),
        Entry::opt(
            "peerkey",
            Value::Str,
            "Peer key file used in key derivation",
        ),
        Entry::opt("peerform", Value::Format, "Peer key format (DER/PEM/P12)"),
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
        Entry::flag("hexdump", "Hex dump output"),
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
        Entry::Section("Provider options"),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
    ],
};

/// What `pkeyutl` does. The last one named wins; signing is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Op {
    #[default]
    Sign,
    Verify,
    Derive,
    Encap,
    Decap,
}

impl Op {
    /// The table operation a key must take part in.
    fn needs(self) -> Operation {
        match self {
            Self::Sign | Self::Verify => Operation::Sign,
            Self::Derive => Operation::Derive,
            Self::Encap | Self::Decap => Operation::Kem,
        }
    }
}

/// A `pkeyutl` command line, read before any work is done.
#[derive(Debug, Default)]
struct PkeyutlRequest<'a> {
    op: Op,
    input: Option<&'a str>,
    inkey: Option<&'a str>,
    keyform: Option<FileFormat>,
    pubin: bool,
    peerkey: Option<&'a str>,
    peerform: Option<FileFormat>,
    sigfile: Option<&'a str>,
    out: Option<&'a str>,
    secret: Option<&'a str>,
    hexdump: bool,
    rawin: bool,
    digest: Option<&'a str>,
    pkeyopts: Vec<&'a str>,
    codecs: KeyCodecs,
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

/// What the `-pkeyopt` values set for a signature.
#[derive(Debug, Default)]
struct SignatureParams {
    /// The FIPS 204 or FIPS 205 context string, at most 255 bytes.
    context: Vec<u8>,
    deterministic: bool,
    /// The randomness to sign with, for tests: 32 bytes for ML-DSA, n for
    /// SLH-DSA. It wins over `deterministic`.
    entropy: Option<Zeroizing<Vec<u8>>>,
    /// `message-encoding` switched off: the input is M′ itself.
    raw: bool,
    /// ML-DSA only: the input is the 64-byte μ.
    mu: bool,
}

/// What the `-pkeyopt` values set, by the kind of operation.
#[derive(Debug)]
enum Params {
    Signature(SignatureParams),
    /// The ML-KEM encapsulation message m, for tests.
    Kem(Option<Zeroizing<[u8; 32]>>),
    None,
}

/// Where the operation's output goes.
enum Sink {
    Stdout,
    File(std::fs::File),
}

impl Sink {
    fn write(&mut self, bytes: &[u8], io: &mut Io<'_>) -> bool {
        match self {
            Self::Stdout => io.stdout.write_all(bytes).is_ok(),
            Self::File(file) => file.write_all(bytes).is_ok(),
        }
    }
}

const ONESHOT_STDIN: &str =
    "Error: unable to determine size of file '(null)' for oneshot operation";
const ONESHOT_NOT_A_FILE: &str = "Error: failed to use memory-mapped file";
const OPERATION_ERROR: &str = "Public Key operation error";

/// Runs `pkeyutl`.
pub fn run(args: &[String], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| operate(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("pkeyutl", &SPEC, error, io)
}

fn parse<'a>(args: &'a [String], io: &mut Io<'_>) -> Result<PkeyutlRequest<'a>, u8> {
    let mut request = PkeyutlRequest::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => return Err(fail(&ParseError::Unknown(name), io)),
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        match opt {
            "sign" => request.op = Op::Sign,
            "verify" => request.op = Op::Verify,
            "derive" => request.op = Op::Derive,
            "encap" => request.op = Op::Encap,
            "decap" => request.op = Op::Decap,
            "in" => request.input = Some(value),
            "inkey" => request.inkey = Some(value),
            "keyform" => request.keyform = FileFormat::parse(value),
            "pubin" => request.pubin = true,
            "peerkey" => request.peerkey = Some(value),
            "peerform" => request.peerform = FileFormat::parse(value),
            "sigfile" => request.sigfile = Some(value),
            "out" => request.out = Some(value),
            "secret" => request.secret = Some(value),
            "hexdump" => request.hexdump = true,
            "rawin" => request.rawin = true,
            "digest" => request.digest = Some(value),
            "pkeyopt" => request.pkeyopts.push(value),
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    let _ = writeln!(io.stderr, "pkeyutl: {line}");
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        return Err(fail(&ParseError::Extra(param), io));
    }
    let usage = if request.inkey.is_none() {
        Some("no private key given (-inkey parameter).")
    } else if request.peerkey.is_some() && request.op != Op::Derive {
        Some("-peerkey option not allowed without -derive.")
    } else if (request.rawin || request.digest.is_some())
        && !matches!(request.op, Op::Sign | Op::Verify)
    {
        Some("-digest and -rawin can only be used with -sign or -verify")
    } else {
        None
    };
    if let Some(line) = usage {
        return Err(fail(&ParseError::Usage(line.to_string()), io));
    }
    Ok(request)
}

fn operate(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let key = load_key(request, io)?;
    let algorithm = key.algorithm();
    let usable = KeyType::of(algorithm).is_some_and(|row| row.can(request.op.needs()));
    if !usable || (request.op == Op::Decap && matches!(key, Key::Public(_))) {
        let _ = writeln!(io.stderr, "pkeyutl: Error initializing context");
        return Err(1);
    }
    if request.digest.is_some() && is_post_quantum(algorithm) {
        let _ = writeln!(
            io.stderr,
            "pkeyutl: -digest (prehash) is not supported with {}",
            algorithm.name()
        );
        return Err(1);
    }
    let params = pkeyopt_params(request.op, algorithm, &request.pkeyopts).map_err(|opt| {
        let _ = writeln!(io.stderr, "pkeyutl: Can't set parameter \"{opt}\":");
        1u8
    })?;
    match (request.op, request.sigfile) {
        (Op::Verify, None) => {
            let _ = writeln!(io.stderr, "pkeyutl: No signature file specified for verify");
            return Err(1);
        }
        (Op::Verify, Some(_)) | (_, None) => {}
        (_, Some(_)) => {
            let _ = writeln!(
                io.stderr,
                "pkeyutl: Signature file specified for non verify"
            );
            return Err(1);
        }
    }
    let input = match (request.op, request.input) {
        (Op::Encap, _) | (_, None) => None,
        (_, Some(path)) => Some(open_input(path, io).ok_or(1u8)?),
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
            let message = read_oneshot(input, request.input.is_some());
            match signature {
                Some(signature) => Ok(verify(&key, &params, message, &signature, &mut sink, io)),
                None => sign(request, &key, &params, message, &mut sink, io),
            }
        }
        Op::Derive => {
            let _ = writeln!(io.stderr, "pkeyutl: Error initializing context");
            Err(1)
        }
    }
}

fn is_post_quantum(algorithm: KeyAlgorithm) -> bool {
    matches!(
        algorithm,
        KeyAlgorithm::MlKem(_) | KeyAlgorithm::MlDsa(_) | KeyAlgorithm::SlhDsa(_)
    )
}

/// The `-inkey` key: private unless `-pubin` or `-encap` asks for the
/// public one.
fn load_key(request: &PkeyutlRequest<'_>, io: &mut Io<'_>) -> Result<Key, u8> {
    let needs_private = matches!(request.op, Op::Sign | Op::Derive);
    let public = request.pubin || request.op == Op::Encap;
    if needs_private && request.pubin {
        let _ = writeln!(io.stderr, "A private key is needed for this operation");
        let _ = writeln!(io.stderr, "pkeyutl: Error loading key");
        return Err(1);
    }
    let source = KeySource {
        path: request.inkey,
        format: request.keyform,
        description: public.then_some("public key"),
    };
    let key = if public {
        source.public_key(&request.codecs, io).map(Key::Public)
    } else {
        source.private_key(&request.codecs, io).map(Key::Private)
    };
    key.map_err(|_| {
        let _ = writeln!(io.stderr, "pkeyutl: Error loading key");
        1
    })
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
    pkeyopts: &[&'a str],
) -> Result<Params, &'a str> {
    let mut params = match op {
        Op::Sign | Op::Verify => Params::Signature(SignatureParams::default()),
        Op::Encap => Params::Kem(None),
        Op::Decap | Op::Derive => Params::None,
    };
    for &opt in pkeyopts {
        let (name, value) = split_pkeyopt(opt);
        let value = value.ok_or(opt)?;
        let set = match (&mut params, algorithm) {
            (Params::Signature(params), KeyAlgorithm::MlDsa(_)) => {
                set_signature(params, name, value, 32, true)
            }
            (Params::Signature(params), KeyAlgorithm::SlhDsa(set)) => {
                set_signature(params, name, value, set.n(), false)
            }
            (Params::Kem(ikme), KeyAlgorithm::MlKem(_)) => match name {
                "hexikme" | "ikme" => text_or_hex(name == "hexikme", value)
                    .and_then(|bytes| <[u8; 32]>::try_from(&bytes[..]).ok())
                    .map(|m| *ikme = Some(Zeroizing::new(m))),
                _ => None,
            },
            // Decapsulation takes the encapsulation entropy and ignores it.
            (Params::None, KeyAlgorithm::MlKem(_)) if op == Op::Decap => match name {
                "hexikme" | "ikme" => text_or_hex(name == "hexikme", value).map(drop),
                _ => None,
            },
            _ => None,
        };
        set.ok_or(opt)?;
    }
    Ok(params)
}

/// Sets one signature parameter of ML-DSA (`ml_dsa` true, whose entropy is
/// 32 bytes) or SLH-DSA (n bytes of entropy). `None` for a name or value
/// the algorithm does not take.
fn set_signature(
    params: &mut SignatureParams,
    name: &str,
    value: &str,
    entropy_len: usize,
    ml_dsa: bool,
) -> Option<()> {
    match name {
        "deterministic" => {
            let value = int_value(value)?;
            // ML-DSA turns deterministic signing on for 1 alone.
            params.deterministic = if ml_dsa { value == 1 } else { switch(value) };
        }
        "test-entropy" | "hextest-entropy" => {
            let entropy = text_or_hex(name == "hextest-entropy", value)?;
            if entropy.len() != entropy_len {
                return None;
            }
            params.entropy = Some(entropy);
        }
        "context-string" | "hexcontext-string" => {
            let context = text_or_hex(name == "hexcontext-string", value)?;
            if context.len() > 255 {
                return None;
            }
            params.context = context.to_vec();
        }
        "message-encoding" => params.raw = !switch(int_value(value)?),
        "mu" if ml_dsa => params.mu = switch(int_value(value)?),
        _ => return None,
    }
    Some(())
}

/// Opens `-out`, or stdout without it. `command` prefixes the message when
/// the file does not open.
fn open_sink(
    path: Option<&str>,
    access: Access,
    command: Option<&str>,
    io: &mut Io<'_>,
) -> Result<Sink, u8> {
    match path {
        Some(path) => create_output(path, access, command, io)
            .map(Sink::File)
            .map_err(|_| 1),
        None => Ok(Sink::Stdout),
    }
}

fn read_signature(path: &str, io: &mut Io<'_>) -> Result<Vec<u8>, u8> {
    std::fs::read(path).map_err(|_| {
        let _ = writeln!(io.stderr, "Can't open signature file {path}");
        1
    })
}

/// The whole input of a one-shot signature, or the line the oracle prints
/// when it cannot map it: stdin, or a file that is not a regular file.
fn read_oneshot(input: Option<std::fs::File>, named: bool) -> Result<Vec<u8>, &'static str> {
    let Some(mut file) = input.filter(|_| named) else {
        return Err(ONESHOT_STDIN);
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(ONESHOT_NOT_A_FILE);
    }
    let mut message = Vec::new();
    file.read_to_end(&mut message)
        .map_err(|_| ONESHOT_NOT_A_FILE)?;
    Ok(message)
}

fn sign(
    request: &PkeyutlRequest<'_>,
    key: &Key,
    params: &SignatureParams,
    message: Result<Vec<u8>, &'static str>,
    sink: &mut Sink,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let signature = message
        .map_err(|line| {
            let _ = writeln!(io.stderr, "{line}");
        })
        .ok()
        .and_then(|message| match key {
            Key::Private(key) => sign_with(key, params, &message),
            Key::Public(_) => None,
        });
    let Some(signature) = signature else {
        let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
        return Err(1);
    };
    let bytes = if request.hexdump {
        hexdump(&signature).into_bytes()
    } else {
        signature
    };
    Ok(if sink.write(&bytes, io) { 0 } else { 1 })
}

/// The signature of `message`, or `None` when the parameters do not fit
/// it (an μ that is not 64 bytes) or the system's generator fails.
fn sign_with(key: &PrivateKey, params: &SignatureParams, message: &[u8]) -> Option<Vec<u8>> {
    match key {
        PrivateKey::MlDsa(key) => {
            let rnd = match &params.entropy {
                Some(entropy) => Zeroizing::new(<[u8; 32]>::try_from(&entropy[..]).ok()?),
                None if params.deterministic => Zeroizing::new([0; 32]),
                None => {
                    let mut rnd = Zeroizing::new([0; 32]);
                    SystemRng.fill_bytes(&mut rnd[..]).ok()?;
                    rnd
                }
            };
            if params.mu {
                return Some(key.sign_mu(message.try_into().ok()?, &rnd));
            }
            Some(key.sign_internal(&encode_message(params, message), &rnd))
        }
        PrivateKey::SlhDsa(key) => {
            let random;
            let addrnd = match &params.entropy {
                Some(entropy) => Some(&entropy[..]),
                None if params.deterministic => None,
                None => {
                    let mut bytes = Zeroizing::new(vec![0; key.parameter_set().n()]);
                    SystemRng.fill_bytes(&mut bytes).ok()?;
                    random = bytes;
                    Some(&random[..])
                }
            };
            key.sign_internal(&encode_message(params, message), addrnd)
                .ok()
        }
        _ => None,
    }
}

/// M′, the string ML-DSA and SLH-DSA sign: `0 ‖ len(ctx) ‖ ctx ‖ M`, or
/// M itself with message encoding off.
fn encode_message(params: &SignatureParams, message: &[u8]) -> Vec<u8> {
    if params.raw {
        return message.to_vec();
    }
    let mut encoded = Vec::with_capacity(2 + params.context.len() + message.len());
    encoded.push(0);
    // The context is at most 255 bytes, checked when it was set.
    encoded.push(u8::try_from(params.context.len()).unwrap_or(u8::MAX));
    encoded.extend_from_slice(&params.context);
    encoded.extend_from_slice(message);
    encoded
}

fn verify(
    key: &Key,
    params: &SignatureParams,
    message: Result<Vec<u8>, &'static str>,
    signature: &[u8],
    sink: &mut Sink,
    io: &mut Io<'_>,
) -> u8 {
    let verified = match message {
        Ok(message) => verify_with(&key.public(), params, &message, signature),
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
    if sink.write(line.as_bytes(), io) {
        code
    } else {
        1
    }
}

fn verify_with(
    key: &PublicKey,
    params: &SignatureParams,
    message: &[u8],
    signature: &[u8],
) -> bool {
    match key {
        PublicKey::MlDsa(key) => {
            if params.mu {
                return <&[u8; 64]>::try_from(message)
                    .is_ok_and(|mu| key.verify_mu(mu, signature).is_ok());
            }
            key.verify_internal(&encode_message(params, message), signature)
                .is_ok()
        }
        PublicKey::SlhDsa(key) => key
            .verify_internal(&encode_message(params, message), signature)
            .is_ok(),
        _ => false,
    }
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
        create_output(secret_path, Access::Private, Some("pkeyutl"), io).map_err(|_| 1u8)?;
    let PublicKey::MlKem(public) = key.public() else {
        return Err(1);
    };
    let encapsulated = match params {
        Params::Kem(Some(m)) => Some(public.encapsulate_internal(m)),
        _ => public.encapsulate(&mut SystemRng).ok(),
    };
    let Some((ciphertext, shared)) = encapsulated else {
        let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
        return Err(1);
    };
    let bytes = if request.hexdump {
        hexdump(&ciphertext).into_bytes()
    } else {
        ciphertext
    };
    let written = sink.write(&bytes, io) && secret_file.write_all(shared.as_bytes()).is_ok();
    Ok(if written { 0 } else { 1 })
}

fn decap(
    request: &PkeyutlRequest<'_>,
    key: &Key,
    input: Option<std::fs::File>,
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
    let ciphertext = match input {
        Some(mut file) => read_secret(&mut file, 0),
        None => read_secret(io.stdin, 0),
    };
    let Ok(ciphertext) = ciphertext else {
        let _ = writeln!(io.stderr, "Error reading input Data");
        return Err(1);
    };
    let Key::Private(PrivateKey::MlKem(key)) = key else {
        return Err(1);
    };
    let Ok(shared) = key.decapsulate(&ciphertext) else {
        let _ = writeln!(io.stderr, "{OPERATION_ERROR}");
        return Err(1);
    };
    Ok(if sink.write(shared.as_bytes(), io) {
        0
    } else {
        1
    })
}

/// `bytes` as the oracle's `-hexdump` prints them: sixteen to a line after
/// a four-digit hex offset, a `-` between the eighth and ninth, and the
/// printable ASCII characters at column 57, `.` for the rest.
fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(16) * 74);
    for (row, line) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:04x} - ", row * 16));
        for column in 0..16 {
            match line.get(column) {
                Some(byte) => {
                    let sep = if column == 7 && line.len() > 8 {
                        '-'
                    } else {
                        ' '
                    };
                    out.push_str(&format!("{byte:02x}{sep}"));
                }
                None => out.push_str("   "),
            }
        }
        out.push_str("  ");
        out.extend(line.iter().map(|&byte| {
            if (0x20..0x7f).contains(&byte) {
                char::from(byte)
            } else {
                '.'
            }
        }));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::hexdump;
    use crate::commands::testing::run;

    #[test]
    fn hexdump_matches_the_oracle_on_a_short_last_line() {
        let mut bytes = vec![0u8; 16];
        bytes.extend_from_slice(&[0x11, 0x1b, 0x39, 0x4b]);
        let dump = hexdump(&bytes);
        let last = dump.lines().last().unwrap_or_default();
        assert_eq!(
            last,
            "0010 - 11 1b 39 4b                                       ..9K"
        );
        assert!(dump.starts_with("0000 - 00 00 00 00 00 00 00 00-00 00"));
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
    }

    #[test]
    fn signing_with_a_public_key_fails_before_loading() {
        assert_eq!(
            run(
                &["pkeyutl", "-sign", "-pubin", "-inkey", "missing.pem"],
                b""
            )
            .2,
            "A private key is needed for this operation\npkeyutl: Error loading key\n"
        );
    }
}
