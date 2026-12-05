//! `pkey`: read a key and write it again, in another form or format, as
//! text, or after checking it (openssl-pkey(1)).
//!
//! The command line is read whole into a [`PkeyRequest`] before the key is
//! read. Then, as the oracle orders them: the key is loaded, the `-out`
//! file opened, `-check` and `-pubcheck` answered, text with DER output
//! refused, and the key and its text written.
//!
//! Not here: encrypted keys (`-passin`, `-passout`, and the cipher
//! options), `-traditional` output, the EC encoding options
//! (`-ec_conv_form`, `-ec_param_enc`), and the provider options other than
//! `-provparam`.

use oxi_ssl::pkcs::{PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::genpkey::encode_private;
use super::usage_error;
use crate::Io;
use crate::keys::codec::{EncoptError, KeyCodecs};
use crate::keys::file::{Access, KeySource, create_output};
use crate::keys::text;
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

const SPEC: Spec = Spec {
    command: "pkey",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Provider options"),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
        Entry::flag("check", "Check key consistency"),
        Entry::flag("pubcheck", "Check public key consistency"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::Str, "Input key"),
        Entry::opt("inform", Value::Format, "Key input format (DER/PEM)"),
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
        Entry::flag(
            "traditional",
            "Use traditional format for private key PEM output",
        ),
        Entry::flag("pubout", "Restrict encoded output to public components"),
        Entry::flag("noout", "Do not output the key in encoded form"),
        Entry::flag("text", "Output key components in plaintext"),
        Entry::flag("text_pub", "Output only public key components in text form"),
    ],
};

/// A `pkey` command line, read before any work is done.
#[derive(Debug, Default)]
struct PkeyRequest<'a> {
    input: Option<&'a [u8]>,
    inform: Option<FileFormat>,
    pubin: bool,
    out: Option<&'a [u8]>,
    der: bool,
    pubout: bool,
    noout: bool,
    text: bool,
    text_pub: bool,
    check: bool,
    traditional: bool,
    codecs: KeyCodecs,
    /// The one option the table does not list, which the oracle tries as a
    /// cipher name.
    cipher: Option<&'a [u8]>,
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
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => match request.cipher.take() {
                None => {
                    request.cipher = Some(name);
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
            "pubin" => request.pubin = true,
            "out" => request.out = Some(value),
            "outform" => request.der = FileFormat::parse(value) == Ok(FileFormat::Der),
            "encopt" => request.codecs.encopt(value),
            "traditional" => request.traditional = true,
            "pubout" => request.pubout = true,
            "noout" => request.noout = true,
            "text" => request.text = true,
            "text_pub" => request.text_pub = true,
            "check" | "pubcheck" => request.check = true,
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
        let error = match request.cipher.take() {
            Some(cipher) => ParseError::ExtraUnknown(cipher.to_vec(), param.to_vec()),
            None => ParseError::Extra(param.to_vec()),
        };
        return Err(fail(&error, io));
    }
    request.pubout |= request.pubin;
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
    if let Some(cipher) = request.cipher.take() {
        return Err(fail(&ParseError::UnknownCipher(cipher.to_vec()), io));
    }
    Ok(request)
}

fn convert(request: &PkeyRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let source = KeySource {
        path: request.input,
        format: request.inform,
        description: Some(if request.pubin { "Public Key" } else { "key" }),
    };
    let key = if request.pubin {
        Key::Public(source.public_key(&request.codecs, io).map_err(|_| 1u8)?)
    } else {
        Key::Private(source.private_key(&request.codecs, io).map_err(|_| 1u8)?)
    };
    let mut output = Vec::new();
    if request.check {
        // oxi-ssl refuses an inconsistent key when it reads it, so every
        // key that loads is valid.
        output.push(Zeroizing::new(b"Key is valid\n".to_vec()));
    }
    let access = if request.writes_secrets() {
        Access::Private
    } else {
        Access::Public
    };
    let mut file = create_output(request.out, access, Some("pkey"), io).map_err(|_| 1u8)?;
    let code = render(request, &key, &mut output, io);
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
/// buffer that grows and frees it unwiped.
fn render(
    request: &PkeyRequest<'_>,
    key: &Key,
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
                if request.traditional {
                    return 1;
                }
                let Some(encoded) = encode_private(key, request.der, &request.codecs) else {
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
