//! `rsa`: read an RSA key and write it again, in another form or format, as
//! text, as its modulus, or after checking it (openssl-rsa(1)).
//!
//! The command line is read whole first. Then, as the oracle orders them:
//! the passphrases are read, the key is loaded (any form `pkey` reads, and
//! Microsoft's blobs and PVK files, decrypted with `-passin`), a key that is
//! not RSA is refused, the output opens, and the text, the modulus, the
//! check, and the key are written to it, the key after `writing RSA key` on
//! stderr. A private key is PKCS#8, encrypted under a cipher option with
//! PBES2, or with `-traditional` PKCS#1, encrypted with the traditional PEM
//! encryption; a public key is a SubjectPublicKeyInfo or, with
//! `-RSAPublicKey_out`, a PKCS#1 RSAPublicKey. `-outform MSBLOB` writes
//! Microsoft's blobs and `PVK` the PVK file, unencrypted under `-pvk-none`
//! only: its encryption keys RC4, which OpenSSL 4.1 leaves to its legacy
//! provider, so the oracle fails there, as here.
//!
//! A key whose parts do not fit together loads, as the oracle loads it, and
//! `-check` says `RSA key not ok` on stderr for it, or for a prime that is
//! not one, and goes on to write the rest, as the oracle does.
//!
//! Not here: an RSA-PSS key in the traditional form, which the oracle
//! writes under `RSA-PSS PRIVATE KEY`, a label no reader takes; ciphers
//! PBES2 or the PEM encryption cannot run here (`super::key_cipher`); and
//! the provider options other than `-provider default` and `base`.

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use super::key_cipher::{self, KeyCipher};
use super::params::Providers;
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, KeySource, Output, create_output};
use crate::keys::pass::{self, NewPassphrase, PASSWORDS_FAILURE};
use crate::keys::text;
use crate::keys::write::{self, Encoding};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "rsa",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("check", "Verify key consistency"),
        Entry::flag("", "Any supported cipher"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::Str, "Input file"),
        Entry::opt("inform", Value::Format, "Input format (DER/PEM/P12)"),
        Entry::flag("pubin", "Expect a public key in input file"),
        Entry::flag("RSAPublicKey_in", "Input is an RSAPublicKey"),
        Entry::opt("passin", Value::Str, "Input file pass phrase source"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt(
            "outform",
            Value::Format,
            "Output format, one of DER PEM PVK",
        ),
        Entry::flag("pubout", "Output a public key"),
        Entry::flag("RSAPublicKey_out", "Output is an RSAPublicKey"),
        Entry::opt("passout", Value::Str, "Output file pass phrase source"),
        Entry::flag("noout", "Don't print key out"),
        Entry::flag("text", "Print the key in text"),
        Entry::flag("modulus", "Print the RSA key modulus"),
        Entry::flag("traditional", "Use traditional format for private keys"),
        Entry::Section("PVK options"),
        Entry::flag("pvk-strong", "Enable 'Strong' PVK encoding level (default)"),
        Entry::flag("pvk-weak", "Enable 'Weak' PVK encoding level"),
        Entry::flag("pvk-none", "Don't enforce PVK encoding"),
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

/// What `-outform` asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum OutForm {
    #[default]
    Pem,
    Der,
    Msblob,
    Pvk,
    /// A format the oracle takes as an option and cannot write a key in.
    Other,
}

/// A `rsa` command line, read before any work is done.
#[derive(Debug, Default)]
struct RsaRequest<'a> {
    input: Option<&'a [u8]>,
    inform: Option<FileFormat>,
    passin: Option<&'a [u8]>,
    pubin: bool,
    out: Option<&'a [u8]>,
    outform: OutForm,
    passout: Option<&'a [u8]>,
    pubout: bool,
    rsa_public_key_out: bool,
    noout: bool,
    text: bool,
    modulus: bool,
    check: bool,
    traditional: bool,
    /// Whether the PVK file is to be encrypted, as it is unless
    /// `-pvk-none` comes last.
    pvk_encrypted: bool,
    codecs: KeyCodecs,
    providers: Providers,
    cipher: Option<KeyCipher>,
}

/// Runs `rsa`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| convert(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("rsa", &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<RsaRequest<'a>, u8> {
    let mut request = RsaRequest {
        pvk_encrypted: true,
        ..RsaRequest::default()
    };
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
            "pubin" | "RSAPublicKey_in" => request.pubin = true,
            "passin" => request.passin = Some(value),
            "out" => request.out = Some(value),
            "outform" => request.outform = out_form(value),
            "pubout" => request.pubout = true,
            "RSAPublicKey_out" => request.rsa_public_key_out = true,
            "passout" => request.passout = Some(value),
            "noout" => request.noout = true,
            "text" => request.text = true,
            "modulus" => request.modulus = true,
            "check" => request.check = true,
            "traditional" => request.traditional = true,
            "pvk-strong" | "pvk-weak" => request.pvk_encrypted = true,
            "pvk-none" => request.pvk_encrypted = false,
            "provider" => request.providers.load("rsa", value, io)?,
            "propquery" => {
                request.providers.query(value);
                request.codecs.propquery(value);
            }
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "rsa: ", line);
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
            .map_err(|refusal| key_cipher::refuse("rsa", &SPEC, name, refusal, true, io))?;
        request.cipher = Some(cipher);
    }
    request.codecs.providers(&request.providers);
    Ok(request)
}

/// The form `-outform` names: PEM, DER, and Microsoft's, and the rest the
/// oracle takes there and cannot write a key in.
fn out_form(value: &[u8]) -> OutForm {
    match FileFormat::parse(value) {
        Ok(FileFormat::Pem) => OutForm::Pem,
        Ok(FileFormat::Der) => OutForm::Der,
        Ok(FileFormat::Msblob) => OutForm::Msblob,
        Ok(FileFormat::Pvk) => OutForm::Pvk,
        _ => OutForm::Other,
    }
}

/// The key `rsa` read.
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

fn convert(request: &RsaRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let passphrases = pass::fetch(
        "rsa",
        request.passin,
        request.passout,
        PASSWORDS_FAILURE,
        io,
    )
    .map_err(|_| 1u8)?;
    let source = KeySource {
        path: request.input,
        format: request.inform,
        description: request.pubin.then_some("public key"),
        passphrase: passphrases.input.as_deref().map(Vec::as_slice),
    };
    let key = if request.pubin {
        Key::Public(source.public_key(&request.codecs, io).map_err(|_| 1u8)?)
    } else {
        Key::Private(source.private_key(&request.codecs, io).map_err(|_| 1u8)?)
    };
    if !matches!(
        key.public().algorithm(),
        KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss
    ) {
        say!(io.stderr, "Not an RSA key");
        return Err(1);
    }
    let public_out = request.pubin || request.pubout || request.rsa_public_key_out;
    let access = if public_out {
        Access::Public
    } else {
        Access::Private
    };
    let mut out = create_output(request.out, access, Some("rsa"), io).map_err(|_| 1u8)?;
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
    if request.modulus {
        let mut line = b"Modulus=".to_vec();
        if let PublicKey::Rsa(rsa) | PublicKey::RsaPss { key: rsa, .. } = key.public() {
            line.extend(hex_upper(&rsa.n()).into_bytes());
        }
        line.push(b'\n');
        pieces.push(Zeroizing::new(line));
    }
    if request.check {
        let Key::Private(private) = &key else {
            write_all(&mut out, &pieces, io)?;
            say!(io.stderr, "Only private keys can be checked");
            return Err(1);
        };
        if request.codecs.base_alone() {
            // The base provider alone has no key manager to check with.
            write_all(&mut out, &pieces, io)?;
            say!(io.stderr, "RSA unable to create PKEY context");
            return Err(1);
        }
        if crate::keys::rsa_key_is_valid(private) == Some(true) {
            pieces.push(Zeroizing::new(b"RSA key ok\n".to_vec()));
        } else {
            say!(io.stderr, "RSA key not ok");
        }
    }
    if !request.noout {
        say!(io.stderr, "writing RSA key");
        match encode(request, &key, passphrases.output, io) {
            Ok(encoded) => pieces.push(encoded),
            Err(Unwritten { partial, line }) => {
                pieces.extend(partial);
                write_all(&mut out, &pieces, io)?;
                say!(io.stderr, line);
                return Err(1);
            }
        }
    }
    write_all(&mut out, &pieces, io)?;
    Ok(0)
}

/// Writes every piece to `out`, each from the wiped buffer it was made in.
fn write_all(
    out: &mut Output<'_>,
    pieces: &[Zeroizing<Vec<u8>>],
    io: &mut Io<'_>,
) -> Result<(), u8> {
    for piece in pieces {
        if let Err(error) = out.write_all(piece, io.stdout) {
            return Err(out.failed("rsa", &error, io.stderr));
        }
    }
    Ok(())
}

/// Bytes in upper-case hex, as `-modulus` prints them.
fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// A key the oracle fails to write: what it wrote of it first, and the
/// line it says.
struct Unwritten {
    partial: Option<Zeroizing<Vec<u8>>>,
    line: &'static str,
}

impl Unwritten {
    fn new(line: &'static str) -> Self {
        Self {
            partial: None,
            line,
        }
    }
}

/// The key as the options ask, in a buffer wiped on drop. A cipher with no
/// passphrase asks for one.
fn encode(
    request: &RsaRequest<'_>,
    key: &Key,
    passout: Option<pass::Passphrase>,
    io: &mut Io<'_>,
) -> Result<Zeroizing<Vec<u8>>, Unwritten> {
    let public = match key {
        Key::Private(_) if request.pubout || request.rsa_public_key_out => Some(key.public()),
        Key::Private(_) => None,
        Key::Public(key) => Some(key.clone()),
    };
    if let Some(public) = public {
        return encode_public(request, &public);
    }
    let Key::Private(key) = key else {
        return Err(Unwritten::new("unable to write key"));
    };
    // The base provider alone has no encoder for a key it read without a
    // key manager.
    if request.codecs.base_alone() {
        let form = match request.outform {
            OutForm::Pem => "PEM format not supported",
            OutForm::Der => "DER format not supported",
            OutForm::Msblob => "MSBLOB format not supported",
            OutForm::Pvk => "PVK format not supported",
            OutForm::Other => "bad output format specified for outfile",
        };
        return Err(Unwritten::new(form));
    }
    match request.outform {
        OutForm::Msblob => {
            return key
                .to_msblob()
                .map_err(|_| Unwritten::new("unable to write key"));
        }
        OutForm::Pvk if request.pvk_encrypted => {
            return Err(Unwritten::new("unable to write key"));
        }
        OutForm::Pvk => {
            return key
                .to_pvk()
                .map_err(|_| Unwritten::new("unable to write key"));
        }
        OutForm::Other => return Err(Unwritten::new("bad output format specified for outfile")),
        OutForm::Pem | OutForm::Der => {}
    }
    let der = request.outform == OutForm::Der;
    let cipher = request.cipher.filter(|_| !(request.traditional && der));
    // Only PEM keeps the traditional form under a cipher (`cipher` above).
    let prompt = if request.traditional {
        NewPassphrase::ForPem
    } else {
        NewPassphrase::Plain
    };
    let passout = match (cipher, passout) {
        (Some(_), Some(passout)) => Some(passout),
        (Some(_), None) => Some(
            pass::prompt_output(prompt, "-passout", io)
                .ok_or_else(|| Unwritten::new("unable to write key"))?,
        ),
        (None, _) => None,
    };
    let passphrase = passout.as_deref().map(Vec::as_slice).unwrap_or_default();
    if request.traditional && key.algorithm() == KeyAlgorithm::RsaPss {
        return Err(Unwritten::new("unable to write key"));
    }
    match cipher {
        Some(cipher) if request.traditional => cipher
            .pem
            .and_then(|pem| write::encrypt_traditional(key, pem, passphrase))
            .ok_or_else(|| Unwritten::new("unable to write key")),
        Some(cipher) => {
            let pbes2 = cipher
                .pbes2
                .ok_or_else(|| Unwritten::new("unable to write key"))?;
            let encoding = Encoding {
                der,
                traditional: false,
                encryption: Some((pbes2, passphrase)),
            };
            write::encode_private(key, &encoding, &request.codecs)
                .ok_or_else(|| Unwritten::new("unable to write key"))
        }
        None => {
            let encoding = Encoding {
                der,
                traditional: request.traditional,
                encryption: None,
            };
            write::encode_private(key, &encoding, &request.codecs)
                .ok_or_else(|| Unwritten::new("unable to write key"))
        }
    }
}

/// The public key as the options ask: a SubjectPublicKeyInfo or a PKCS#1
/// RSAPublicKey, in PEM or DER, or a PUBLICKEYBLOB. A PVK file holds only
/// a private key, so the oracle fails there.
fn encode_public(
    request: &RsaRequest<'_>,
    public: &PublicKey,
) -> Result<Zeroizing<Vec<u8>>, Unwritten> {
    let bytes = match (request.outform, request.rsa_public_key_out) {
        (OutForm::Msblob, _) => public.to_msblob().ok(),
        (OutForm::Pvk, _) => {
            return Err(Unwritten::new("unable to write key"));
        }
        (OutForm::Other, _) => {
            return Err(Unwritten::new("bad output format specified for outfile"));
        }
        (OutForm::Der, true) => public.to_pkcs1_der().ok(),
        (OutForm::Pem, true) => public.to_pkcs1_pem().ok().map(String::into_bytes),
        (OutForm::Der, false) => Some(public.to_der()),
        (OutForm::Pem, false) => Some(public.to_pem().into_bytes()),
    };
    bytes
        .map(Zeroizing::new)
        .ok_or_else(|| Unwritten::new("unable to write key"))
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn options_are_read_before_the_key() {
        assert_eq!(
            run(&["rsa", "-in", "missing.pem", "-aes128", "-aes256"], b"").2,
            "rsa: Multiple cipher or unknown options: -aes128 and -aes256\n\
             rsa: Use -help for summary.\n"
        );
        assert_eq!(
            run(&["rsa", "-in", "missing.pem", "-aes-128-xts"], b"").2,
            "rsa XTS ciphers not supported\nrsa: Use -help for summary.\n"
        );
    }

    #[test]
    fn a_key_that_is_not_rsa_is_refused() {
        let key = "-----BEGIN PRIVATE KEY-----\n\
                   MC4CAQAwBQYDK2VwBCIEIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH\n\
                   -----END PRIVATE KEY-----\n";
        assert_eq!(
            run(&["rsa", "-noout"], key.as_bytes()),
            (1, String::new(), "Not an RSA key\n".to_string())
        );
    }
}
