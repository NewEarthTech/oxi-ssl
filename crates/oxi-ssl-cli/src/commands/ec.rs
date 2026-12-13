//! `ec`: read an EC key and write it again, in another form or format, as
//! text, as its parameters, or after checking it (openssl-ec(1)).
//!
//! The command line is read whole first. Then, as the oracle orders them:
//! the passphrases are read, the key is loaded (any form `pkey` reads,
//! decrypted with `-passin`), the output opens, the text is written to it,
//! `-check` answered on stderr, and the parameters or the key written. A
//! private key is written in its traditional form, SEC 1 for an EC key, or
//! PKCS#1 for an RSA key, which the oracle takes too, and encrypted under a
//! cipher option with the traditional PEM encryption in PEM; DER is never
//! encrypted. A key with no traditional form is refused when it is written.
//! `-conv_form` sets the form of the point, and the private key holds its
//! public key unless `-no_public`, even when it was read without one.
//!
//! oxi-ssl refuses an EC key whose public key is not its scalar's when it
//! reads it, so `-check` says `EC Key valid.` for every private key that
//! loads, and, as the oracle does, `EC Key Invalid!` for a public key.
//!
//! Not here: explicit parameters (`-param_enc explicit`, ADR 0012);
//! ciphers the PEM encryption cannot run here (`super::key_cipher`); and the
//! provider options other than `-provider default` and `base`.

use oxi_ssl::pkcs::{EcParameters, PointFormat, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::key_cipher::{self, KeyCipher};
use super::params::Providers;
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, KeySource, create_output};
use crate::keys::pass::{self, NewPassphrase, PASSWORDS_FAILURE};
use crate::keys::text;
use crate::keys::write::{self, Encoding};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "ec",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::Str, "Input file"),
        Entry::opt("inform", Value::Format, "Input format (DER/PEM/P12)"),
        Entry::flag("pubin", "Expect a public key in input file"),
        Entry::opt("passin", Value::Str, "Input file pass phrase source"),
        Entry::flag("check", "check key consistency"),
        Entry::flag("", "Any supported cipher"),
        Entry::opt(
            "param_enc",
            Value::Str,
            "Selects between named_curve and explicit EC parameter encoding",
        ),
        Entry::opt(
            "conv_form",
            Value::Str,
            "Specifies the point conversion form ",
        ),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt("outform", Value::PemDer, "Output format - DER or PEM"),
        Entry::flag("noout", "Don't print key out"),
        Entry::flag("text", "Print the key"),
        Entry::flag("param_out", "Print the elliptic curve parameters"),
        Entry::flag("pubout", "Output public key, not private"),
        Entry::flag("no_public", "exclude public key from private key"),
        Entry::opt("passout", Value::Str, "Output file pass phrase source"),
        Entry::Section("Provider options"),
        Entry::opt(
            "provider-path",
            Value::Str,
            "Provider load path (must be before 'provider' argument if required)",
        ),
        Entry::opt(
            "provider",
            Value::Str,
            "Provider to load (can be specified multiple times)",
        ),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
        Entry::opt(
            "propquery",
            Value::Str,
            "Property query used when fetching algorithms",
        ),
    ],
};

/// An `ec` command line, read before any work is done.
#[derive(Debug, Default)]
struct EcRequest<'a> {
    input: Option<&'a [u8]>,
    inform: Option<FileFormat>,
    passin: Option<&'a [u8]>,
    pubin: bool,
    out: Option<&'a [u8]>,
    der: bool,
    passout: Option<&'a [u8]>,
    pubout: bool,
    noout: bool,
    text: bool,
    param_out: bool,
    no_public: bool,
    check: bool,
    point_format: Option<PointFormat>,
    /// `-param_enc explicit`, which oxi-ssl does not write.
    explicit: bool,
    codecs: KeyCodecs,
    providers: Providers,
    cipher: Option<KeyCipher>,
}

/// Runs `ec`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| convert(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("ec", &SPEC, error, io)
}

/// The point form `-conv_form` names, as `ec` and `ecparam` take it.
pub(super) fn point_format(value: &[u8]) -> Option<PointFormat> {
    match value {
        b"uncompressed" => Some(PointFormat::Uncompressed),
        b"compressed" => Some(PointFormat::Compressed),
        b"hybrid" => Some(PointFormat::Hybrid),
        _ => None,
    }
}

/// The point forms, as the oracle lists them.
pub(super) const POINT_FORMATS: [&str; 3] = ["uncompressed", "compressed", "hybrid"];

/// The parameter encodings, as the oracle lists them.
pub(super) const PARAM_ENCODINGS: [&str; 2] = ["named_curve", "explicit"];

/// `-param_enc`: whether it asks for explicit parameters, or `None` for a
/// value that names no encoding.
pub(super) fn param_enc(value: &[u8]) -> Option<bool> {
    match value {
        b"named_curve" => Some(false),
        b"explicit" => Some(true),
        _ => None,
    }
}

/// Says a `-conv_form` or `-param_enc` value is not one of `choices`, as
/// the oracle does, and returns the exit code.
pub(super) fn refuse_value(command: &str, spec: &Spec, choices: &[&str], io: &mut Io<'_>) -> u8 {
    say!(io.stderr, command, ": Value must be one of:");
    for choice in choices {
        say!(io.stderr, "\t", choice);
    }
    usage_error(command, spec, &ParseError::Incomplete, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<EcRequest<'a>, u8> {
    let mut request = EcRequest::default();
    let mut cipher_name = None;
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => match cipher_name.replace(name) {
                None => continue,
                Some(first) => {
                    let error = ParseError::MultipleCiphers(first.to_vec(), name.to_vec());
                    return Err(fail(&error, io));
                }
            },
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        match opt {
            "in" => request.input = Some(value),
            "inform" => request.inform = FileFormat::parse(value).ok(),
            "pubin" => request.pubin = true,
            "passin" => request.passin = Some(value),
            "check" => request.check = true,
            "param_enc" => match param_enc(value) {
                Some(explicit) => request.explicit = explicit,
                None => return Err(refuse_value("ec", &SPEC, &PARAM_ENCODINGS, io)),
            },
            "conv_form" => match point_format(value) {
                Some(format) => request.point_format = Some(format),
                None => return Err(refuse_value("ec", &SPEC, &POINT_FORMATS, io)),
            },
            "out" => request.out = Some(value),
            "outform" => request.der = FileFormat::parse(value) == Ok(FileFormat::Der),
            "noout" => request.noout = true,
            "text" => request.text = true,
            "param_out" => request.param_out = true,
            "pubout" => request.pubout = true,
            "no_public" => request.no_public = true,
            "passout" => request.passout = Some(value),
            "provider" => request.providers.load("ec", value, io)?,
            "propquery" => {
                request.providers.query(value);
                request.codecs.propquery(value);
            }
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "ec: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        let error = match cipher_name {
            Some(cipher) => ParseError::ExtraUnknown(cipher.to_vec(), param.to_vec()),
            None => ParseError::Extra(param.to_vec()),
        };
        return Err(fail(&error, io));
    }
    if let Some(name) = cipher_name {
        let cipher = key_cipher::lookup(name)
            .map_err(|refusal| key_cipher::refuse("ec", &SPEC, name, refusal, true, io))?;
        request.cipher = Some(cipher);
    }
    request.codecs.providers(&request.providers);
    Ok(request)
}

/// The key `ec` read.
enum Key {
    Private(PrivateKey),
    Public(PublicKey),
}

impl Key {
    fn set_point_format(&mut self, format: PointFormat) {
        if let Self::Private(PrivateKey::Ec { point_format, .. })
        | Self::Public(PublicKey::Ec { point_format, .. }) = self
        {
            *point_format = format;
        }
    }

    fn public(&self) -> PublicKey {
        match self {
            Self::Private(key) => key.public_key(),
            Self::Public(key) => key.clone(),
        }
    }
}

fn convert(request: &EcRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let passphrases = pass::fetch("ec", request.passin, request.passout, PASSWORDS_FAILURE, io)
        .map_err(|_| 1u8)?;
    let source = KeySource {
        path: request.input,
        format: request.inform,
        description: request.pubin.then_some("public key"),
        passphrase: passphrases.input.as_deref().map(Vec::as_slice),
    };
    let read = if request.pubin {
        source.public_key(&request.codecs, io).map(Key::Public)
    } else {
        source.private_key(&request.codecs, io).map(Key::Private)
    };
    let Ok(mut key) = read else {
        say!(io.stderr, "unable to load Key");
        return Err(1);
    };
    if let Some(format) = request.point_format {
        key.set_point_format(format);
    }
    if let Key::Private(PrivateKey::Ec {
        public_key_included,
        ..
    }) = &mut key
    {
        *public_key_included = !request.no_public;
    }
    let public_out = request.pubin || request.pubout || request.param_out;
    let access = if public_out {
        Access::Public
    } else {
        Access::Private
    };
    let mut out = create_output(request.out, access, Some("ec"), io).map_err(|_| 1u8)?;
    if request.codecs.base_alone() {
        // The oracle sets the key's encoding parameters before anything
        // else, which a key the base provider alone read cannot take.
        say!(io.stderr, "unable to enable public key encoding");
        return Err(1);
    }
    let mut pieces: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    if request.text {
        let dump = match &key {
            Key::Private(key) => text::private_text(key).map(|mut dump| std::mem::take(&mut *dump)),
            Key::Public(key) => text::public_text(key),
        };
        if let Some(dump) = dump {
            pieces.push(Zeroizing::new(dump.into_bytes()));
        }
    }
    if request.check {
        match key {
            Key::Private(_) => say!(io.stderr, "EC Key valid."),
            Key::Public(_) => say!(io.stderr, "EC Key Invalid!"),
        }
    }
    let mut code = 0;
    if !request.noout {
        match encode(request, &key, passphrases.output, io) {
            Some(encoded) => pieces.push(encoded),
            None => code = 1,
        }
    }
    for piece in &pieces {
        if let Err(error) = out.write_all(piece, io.stdout) {
            return Ok(out.failed("ec", &error, io.stderr));
        }
    }
    if code != 0 {
        say!(io.stderr, "unable to write EC key");
    }
    Ok(code)
}

/// What `ec` writes: the parameters with `-param_out`, the public key, or
/// the private key in its traditional form, in a buffer wiped on drop.
/// `None` when the key cannot be written so.
fn encode(
    request: &EcRequest<'_>,
    key: &Key,
    passout: Option<pass::Passphrase>,
    io: &mut Io<'_>,
) -> Option<Zeroizing<Vec<u8>>> {
    if request.param_out {
        let PublicKey::Ec { key: public, .. } = key.public() else {
            return None;
        };
        let parameters = EcParameters::new(public.curve());
        return Some(Zeroizing::new(if request.der {
            parameters.to_der()
        } else {
            parameters.to_pem().into_bytes()
        }));
    }
    let private = match key {
        Key::Private(private) if !request.pubout => private,
        key => {
            let public = key.public();
            return Some(Zeroizing::new(if request.der {
                public.to_der()
            } else {
                public.to_pem().into_bytes()
            }));
        }
    };
    if request.explicit {
        return None;
    }
    match request.cipher {
        Some(cipher) if !request.der => {
            let pem = cipher.pem?;
            let passout = match passout {
                Some(passout) => passout,
                None => pass::prompt_output(NewPassphrase::ForPem, "-passout", io)?,
            };
            write::encrypt_traditional(private, pem, &passout)
        }
        _ => {
            let encoding = Encoding {
                der: request.der,
                traditional: true,
                encryption: None,
            };
            write::encode_private(private, &encoding, &request.codecs)
                .filter(|_| traditional(private))
        }
    }
}

/// Whether the key has a traditional form: SEC 1 for EC, PKCS#1 for RSA.
fn traditional(key: &PrivateKey) -> bool {
    matches!(key, PrivateKey::Ec { .. } | PrivateKey::Rsa(_))
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn a_bad_point_form_is_named_with_the_choices() {
        assert_eq!(
            run(&["ec", "-conv_form", "bogus"], b"").2,
            "ec: Value must be one of:\n\tuncompressed\n\tcompressed\n\thybrid\n\
             ec: Use -help for summary.\n"
        );
    }

    #[test]
    fn a_key_that_does_not_load_says_so_twice() {
        assert_eq!(
            run(&["ec"], b"not a key"),
            (
                1,
                String::new(),
                "Could not find or decode private key from <stdin>\nunable to load Key\n"
                    .to_string()
            )
        );
    }
}
