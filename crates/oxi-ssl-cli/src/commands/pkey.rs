//! `pkey`: read a key and write it again, in another form or format, as
//! text, or after checking it (openssl-pkey(1)).
//!
//! The command line is read whole into a [`PkeyRequest`] before the key is
//! read. Then, as the oracle orders them: the passphrases are read, the key
//! is loaded, decrypted with `-passin` when it is encrypted, the `-out` file
//! opened, `-check` and `-pubcheck` answered, text with DER output refused,
//! and the key and its text written: PKCS#8 or, with `-traditional`, SEC 1
//! for EC and PKCS#1 for RSA, encrypted with a cipher option under
//! `-passout`, PKCS#8 with PBES2 and the traditional forms with the
//! traditional PEM encryption (`Proc-Type` and `DEK-Info`).
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take`]); `-provider base` and `-propquery` change
//! nothing.
//!
//! Not here: explicit EC parameters (`-ec_param_enc explicit`).

use oxi_ssl::pkcs::{PointFormat, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::key_cipher::{self, KeyCipher};
use super::params::{self, Providers};
use super::usage_error;
use crate::Io;
use crate::keys::codec::{EncoptError, KeyCodecs};
use crate::keys::file::{Access, KeySource, create_output};
use crate::keys::pass::{self, NewPassphrase, PASSWORDS_FAILURE};
use crate::keys::text;
use crate::keys::write::{self, Encoding};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "pkey",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::flag("check", "Check key consistency"),
        Entry::flag("pubcheck", "Check public key consistency"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::Str, "Input key"),
        Entry::opt("inform", Value::Format, "Key input format (DER/PEM)"),
        Entry::opt("passin", Value::Str, "Key input pass phrase source"),
        Entry::flag("pubin", "Read only public components from key input"),
        Entry::Section("Output options"),
        Entry::opt(
            "out",
            Value::OutFile,
            "Output file for encoded and/or text output",
        ),
        Entry::opt(
            "outform",
            Value::PemDer,
            "Output encoding format (DER or PEM)",
        ),
        Entry::opt("encopt", Value::Str, "Private key encoder parameter"),
        Entry::flag("", "Any supported cipher to be used for encryption"),
        Entry::opt("passout", Value::Str, "Output PEM file pass phrase source"),
        Entry::flag(
            "traditional",
            "Use traditional format for private key PEM output",
        ),
        Entry::flag("pubout", "Restrict encoded output to public components"),
        Entry::flag("noout", "Do not output the key in encoded form"),
        Entry::flag("text", "Output key components in plaintext"),
        Entry::flag("text_pub", "Output only public key components in text form"),
        Entry::opt(
            "ec_conv_form",
            Value::Str,
            "Specifies the EC point conversion form in the encoding",
        ),
        Entry::opt(
            "ec_param_enc",
            Value::Str,
            "Selects between named_curve and explicit EC parameter encoding",
        ),
    ],
};

/// A `pkey` command line, read before any work is done.
#[derive(Debug, Default)]
struct PkeyRequest<'a> {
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
    text_pub: bool,
    /// `-check` or `-pubcheck`.
    check: bool,
    /// `-check`, which checks a private key's parts with or without
    /// `-pubcheck`.
    check_private: bool,
    traditional: bool,
    codecs: KeyCodecs,
    /// The one option the table does not list, which the oracle tries as a
    /// cipher name.
    cipher_name: Option<&'a [u8]>,
    /// The cipher it names.
    cipher: Option<KeyCipher>,
    /// `-ec_conv_form`, the form an EC key's point is written in.
    point_format: Option<PointFormat>,
    /// `-ec_param_enc`: whether it asked for explicit parameters, which
    /// oxi-ssl does not write.
    param_enc: Option<bool>,
}

impl PkeyRequest<'_> {
    /// Whether the private key itself is written, encoded.
    fn writes_private_key(&self) -> bool {
        !self.pubout && !self.noout
    }

    /// Whether anything written holds private material, so the file is
    /// made readable by its owner only.
    fn writes_secrets(&self) -> bool {
        !self.pubout && (!self.noout || (self.text && !self.text_pub))
    }
}

/// The key `pkey` read.
enum Key {
    Private(PrivateKey),
    Public(PublicKey),
}

impl Key {
    fn public(&self) -> PublicKey {
        match self {
            Self::Private(key) => key.public_key(),
            Self::Public(key) => key.clone(),
        }
    }

    /// Sets the form an EC key's point is written in; `false` for a key
    /// that is not EC, which the oracle refuses.
    fn set_point_format(&mut self, format: PointFormat) -> bool {
        match self {
            Self::Private(PrivateKey::Ec { point_format, .. })
            | Self::Public(PublicKey::Ec { point_format, .. }) => {
                *point_format = format;
                true
            }
            _ => false,
        }
    }

    fn is_ec(&self) -> bool {
        matches!(
            self,
            Self::Private(PrivateKey::Ec { .. }) | Self::Public(PublicKey::Ec { .. })
        )
    }
}

/// Runs `pkey`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| convert(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("pkey", &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<PkeyRequest<'a>, u8> {
    let mut request = PkeyRequest::default();
    let mut providers = Providers::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => match request.cipher_name.take() {
                None => {
                    request.cipher_name = Some(name);
                    continue;
                }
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
            "passin" => request.passin = Some(value),
            "pubin" => request.pubin = true,
            "out" => request.out = Some(value),
            "outform" => request.der = FileFormat::parse(value) == Ok(FileFormat::Der),
            "encopt" => request.codecs.encopt(value),
            "passout" => request.passout = Some(value),
            "traditional" => request.traditional = true,
            "pubout" => request.pubout = true,
            "noout" => request.noout = true,
            "text" => request.text = true,
            "text_pub" => request.text_pub = true,
            "check" => {
                request.check = true;
                request.check_private = true;
            }
            "pubcheck" => request.check = true,
            "ec_conv_form" => {
                request.point_format = Some(match value {
                    b"uncompressed" => PointFormat::Uncompressed,
                    b"compressed" => PointFormat::Compressed,
                    b"hybrid" => PointFormat::Hybrid,
                    _ => {
                        let _ = io.stderr.write_all(
                            b"pkey: Value must be one of:\n\tuncompressed\n\tcompressed\n\thybrid\n",
                        );
                        return Err(fail(&ParseError::Incomplete, io));
                    }
                });
            }
            "ec_param_enc" => match value {
                b"named_curve" => request.param_enc = Some(false),
                b"explicit" => request.param_enc = Some(true),
                _ => {
                    let _ = io
                        .stderr
                        .write_all(b"pkey: Value must be one of:\n\tnamed_curve\n\texplicit\n");
                    return Err(fail(&ParseError::Incomplete, io));
                }
            },
            "propquery" => request.codecs.propquery(value),
            "provider" | "provider-path" => {
                providers.take(SPEC.command, opt, value, io)?;
            }
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "pkey: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        let error = match request.cipher_name.take() {
            Some(cipher) => ParseError::ExtraUnknown(cipher.to_vec(), param.to_vec()),
            None => ParseError::Extra(param.to_vec()),
        };
        return Err(fail(&error, io));
    }
    request.pubout |= request.pubin;
    request.codecs.providers(&providers);
    if request.text && request.text_pub {
        let _ = writeln!(
            io.stderr,
            "Warning: The -text option is ignored with -text_pub"
        );
        request.text = false;
    }
    if request.traditional && !request.writes_private_key() {
        let _ = writeln!(
            io.stderr,
            "Warning: -traditional is ignored with no private key output"
        );
        request.traditional = false;
    }
    if let Some(name) = request.cipher_name.take() {
        // The oracle refuses an authenticated or XTS cipher by its kind as
        // it reads the command line, and any other it takes until it writes
        // the key.
        let cipher = key_cipher::lookup(name)
            .map_err(|refusal| key_cipher::refuse("pkey", &SPEC, name, refusal, true, io))?;
        request.cipher = Some(cipher);
    }
    if request.cipher.is_none() && request.passout.is_some() {
        let _ = writeln!(
            io.stderr,
            "Warning: The -passout option is ignored without a cipher option"
        );
    }
    if request.cipher.is_some() && request.traditional && request.der {
        let _ = writeln!(
            io.stderr,
            "Error: Cipher options are supported only in PEM and non-traditional DER output forms"
        );
        return Err(1);
    }
    Ok(request)
}

fn convert(request: &PkeyRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let passphrases = pass::fetch(
        "pkey",
        request.passin,
        request.passout,
        PASSWORDS_FAILURE,
        io,
    )
    .map_err(|_| 1u8)?;
    let source = KeySource {
        path: request.input,
        format: request.inform,
        description: Some(if request.pubin { "Public Key" } else { "key" }),
        passphrase: passphrases.input.as_deref().map(Vec::as_slice),
    };
    let mut key = if request.pubin {
        Key::Public(source.public_key(&request.codecs, io).map_err(|_| 1u8)?)
    } else {
        Key::Private(source.private_key(&request.codecs, io).map_err(|_| 1u8)?)
    };
    if let Some(format) = request.point_format
        && !key.set_point_format(format)
    {
        return Err(1);
    }
    match request.param_enc {
        Some(_) if !key.is_ec() => return Err(1),
        Some(true) => {
            let _ = writeln!(io.stderr, "pkey: explicit EC parameters are not supported");
            return Err(1);
        }
        _ => {}
    }
    let mut output = Vec::new();
    if request.check && request.codecs.base_alone() {
        // A key the base provider alone read has no key manager to check
        // it, and the oracle says no more than its error stack.
        return Err(1);
    }
    if request.check {
        // An RSA key whose parts do not fit together loads, as the oracle
        // loads it, and -check judges it; every other kind of key that
        // loads is valid, since its reader refuses one that is not.
        let invalid = match &key {
            Key::Private(private) if request.check_private => {
                crate::keys::rsa_key_is_valid(private) == Some(false)
            }
            _ => false,
        };
        if invalid {
            say!(io.stderr, "Key is invalid");
            return Err(1);
        }
        output.push(Zeroizing::new(b"Key is valid\n".to_vec()));
    }
    let access = if request.writes_secrets() {
        Access::Private
    } else {
        Access::Public
    };
    let mut file = create_output(request.out, access, Some("pkey"), io).map_err(|_| 1u8)?;
    let code = render(request, &key, passphrases.output, &mut output, io);
    for piece in &output {
        if let Err(error) = file.write_all(piece, io.stdout) {
            return Ok(file.failed("pkey", &error, io.stderr));
        }
    }
    Ok(code)
}

/// Adds the encoded key and its text to `output`, as far as they can be
/// written, and returns the exit code. Each piece stays in the wiped buffer
/// it was made in and is written from there, so no piece is copied into a
/// buffer that grows and frees it unwiped. `passout` encrypts the key under
/// a cipher; without it the passphrase is asked for.
fn render(
    request: &PkeyRequest<'_>,
    key: &Key,
    passout: Option<pass::Passphrase>,
    output: &mut Vec<Zeroizing<Vec<u8>>>,
    io: &mut Io<'_>,
) -> u8 {
    if (request.text || request.text_pub) && request.der && !request.noout {
        let _ = writeln!(
            io.stderr,
            "Error: Text output cannot be combined with DER output"
        );
        return 1;
    }
    if !request.noout {
        match (key, request.pubout) {
            (Key::Private(key), false) => {
                let prompt = if request.traditional {
                    NewPassphrase::Pem
                } else {
                    NewPassphrase::Plain
                };
                let passout = match (request.cipher, passout) {
                    (Some(_), Some(passout)) => Some(passout),
                    (Some(_), None) => match pass::prompt_output(prompt, "-passout", io) {
                        Some(passout) => Some(passout),
                        None => return 1,
                    },
                    (None, _) => None,
                };
                let mut encoding = Encoding {
                    der: request.der,
                    traditional: request.traditional,
                    encryption: None,
                };
                // A cipher without the form the key is written in fails
                // here, as the oracle's does.
                let encoded = match (request.traditional, request.cipher, &passout) {
                    (true, Some(cipher), Some(passout)) => cipher
                        .pem
                        .and_then(|pem| write::encrypt_traditional(key, pem, passout)),
                    (false, Some(cipher), Some(passout)) => cipher.pbes2.and_then(|pbes2| {
                        encoding.encryption = Some((pbes2, passout.as_slice()));
                        write::encode_private(key, &encoding, &request.codecs)
                    }),
                    _ => write::encode_private(key, &encoding, &request.codecs),
                };
                // The base provider alone writes a private key only in its
                // traditional form, unencrypted.
                let encoded = encoded.filter(|_| {
                    !request.codecs.base_alone()
                        || (request.traditional && request.cipher.is_none())
                });
                let Some(encoded) = encoded else {
                    if let Some(EncoptError::MissingValue(text)) = request.codecs.encopt_error() {
                        say!(io.stderr, "Missing encoder option value: ", text);
                    }
                    return 1;
                };
                output.push(encoded);
            }
            (key, _) => {
                let public = key.public();
                output.push(Zeroizing::new(if request.der {
                    public.to_der()
                } else {
                    public.to_pem().into_bytes()
                }));
            }
        }
    }
    match key {
        Key::Private(key) if request.text && !request.pubout => {
            if let Some(mut dump) = text::private_text(key) {
                output.push(Zeroizing::new(std::mem::take(&mut *dump).into_bytes()));
            }
        }
        key if request.text || request.text_pub => {
            if let Some(dump) = text::public_text(&key.public()) {
                output.push(Zeroizing::new(dump.into_bytes()));
            }
        }
        _ => {}
    }
    0
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn an_unknown_option_fails_before_the_key_is_read() {
        assert_eq!(
            run(&["pkey", "-in", "missing.pem", "-bogus"], b""),
            (
                1,
                String::new(),
                "pkey: Unknown option or cipher: bogus\npkey: Use -help for summary.\n".to_string()
            )
        );
    }

    #[test]
    fn warnings_come_before_the_key_is_read() {
        let (code, _, err) = run(&["pkey", "-in", "missing.pem", "-text", "-text_pub"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "Warning: The -text option is ignored with -text_pub\n\
                 Could not open file or uri for loading private key of key from missing.pem: \
                 No such file or directory\n"
            )
        );
    }

    #[test]
    fn stdin_that_holds_no_key_is_named() {
        assert_eq!(
            run(&["pkey", "-pubin"], b"no key").2,
            "Could not find or decode private key of Public Key from <stdin>\n"
        );
    }
}
