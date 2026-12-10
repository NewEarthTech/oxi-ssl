//! `pkcs12`: print what a PKCS #12 file holds, or write one from a key and
//! its certificates with `-export` (openssl-pkcs12(1)).
//!
//! The command line is read whole into a [`Request`], acting on `-keypbe`
//! and `-certpbe` as they are read and on a cipher option once all are, as
//! the oracle does. Then, in the oracle's order: a warning for each option
//! the mode ignores, the `-twopass` checks, the passphrases, and the work
//! of the mode, in `import` or `export`. Both create an output file with
//! mode 0600 on Unix, readable by its owner only, whatever it holds; a file
//! that already exists keeps its mode, as it does under the oracle.
//!
//! Not here (`docs/research/cli-pkcs12.md`): the legacy provider's RC2,
//! RC4 and DES schemes, which `-legacy` writes certificates with; PBES2 and
//! output encryption over modes other than CBC and ECB; and the provider
//! options other than `-provider default`, `-propquery` and `-provparam`.

mod export;
mod import;
mod objects;
pub(super) mod store;
mod text;

use oxi_ssl::pkcs::Pbes2Cipher;
use oxi_ssl::pkcs::pkcs12::{KeyUsage, Pkcs12PbeCipher};

use super::enc::cipher::Lookup;
use super::params::Providers;
use super::random::{self, RandomState};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::pass::{self, Passphrase};
use crate::keys::write;
use crate::opts::{Entry, ParseError, Spec, Token, Value};
use crate::verification::Trust;

const SPEC: Spec = Spec {
    command: "pkcs12",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("in", Value::InFile, "Input file"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt("passin", Value::Str, "Input file pass phrase source"),
        Entry::opt("passout", Value::Str, "Output file pass phrase source"),
        Entry::opt(
            "password",
            Value::Str,
            "Set PKCS#12 import/export password source",
        ),
        Entry::flag("twopass", "Separate MAC, encryption passwords"),
        Entry::flag("nokeys", "Don't output private keys"),
        Entry::flag("nocerts", "Don't output certificates"),
        Entry::flag("noout", "Don't output anything, just verify PKCS#12 input"),
        Entry::flag(
            "legacy",
            "Use legacy encryption: 3DES_CBC for keys, RC2_CBC for certs",
        ),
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
        Entry::Section("Random state options"),
        random::RAND,
        random::WRITERAND,
        Entry::Section("PKCS#12 import (parsing PKCS#12) options"),
        Entry::flag("info", "Print info about PKCS#12 structure"),
        Entry::flag("nomacver", "Don't verify integrity MAC"),
        Entry::flag("clcerts", "Only output client certificates"),
        Entry::flag("cacerts", "Only output CA certificates"),
        Entry::flag("", "Any supported cipher for output encryption"),
        Entry::flag("noenc", "Don't encrypt private keys"),
        Entry::flag("nodes", "Don't encrypt private keys; deprecated"),
        Entry::Section("PKCS#12 output (export) options"),
        Entry::flag("export", "Create PKCS12 file"),
        Entry::opt(
            "inkey",
            Value::Str,
            "Private key, else read from -in input file",
        ),
        Entry::opt(
            "certfile",
            Value::InFile,
            "Extra certificates for PKCS12 output",
        ),
        Entry::opt(
            "passcerts",
            Value::Str,
            "Certificate file pass phrase source",
        ),
        Entry::flag("chain", "Build and add certificate chain for EE cert,"),
        Entry::Note("which is the 1st cert from -in matching the private key (if given)"),
        Entry::opt(
            "untrusted",
            Value::InFile,
            "Untrusted certificates for chain building",
        ),
        Entry::opt(
            "CAfile",
            Value::InFile,
            "File in PEM format with trusted CA certs",
        ),
        Entry::opt(
            "CApath",
            Value::Dir,
            "Dir with trusted CA cert files in PEM format",
        ),
        Entry::opt("CAstore", Value::Uri, "URI of store with trusted CA certs"),
        Entry::flag("no-CAfile", "Do not load the default certificates file"),
        Entry::flag(
            "no-CApath",
            "Do not load certificates from the default certificates directory",
        ),
        Entry::flag(
            "no-CAstore",
            "Do not load certificates from the default certificates store",
        ),
        Entry::opt("name", Value::Str, "Use name as friendly name"),
        Entry::opt(
            "caname",
            Value::Str,
            "Use name as CA friendly name (can be repeated)",
        ),
        Entry::opt("CSP", Value::Str, "Microsoft CSP name"),
        Entry::flag("LMK", "Add local machine keyset attribute to private key"),
        Entry::flag("keyex", "Set key type to MS key exchange"),
        Entry::flag("keysig", "Set key type to MS key signature"),
        Entry::opt(
            "keypbe",
            Value::Str,
            "Private key PBE algorithm (default AES-256 CBC)",
        ),
        Entry::opt(
            "certpbe",
            Value::Str,
            "Certificate PBE algorithm (default PBES2 with PBKDF2 and AES-256 CBC)",
        ),
        Entry::flag(
            "descert",
            "Encrypt output with 3DES (default PBES2 with PBKDF2 and AES-256 CBC)",
        ),
        Entry::opt(
            "macalg",
            Value::Str,
            "Digest algorithm to use in MAC (default SHA256)",
        ),
        Entry::flag("pbmac1_pbkdf2", "Use PBMAC1 with PBKDF2 instead of MAC"),
        Entry::opt(
            "pbmac1_pbkdf2_md",
            Value::Str,
            "Digest to use for PBMAC1 KDF (default SHA256)",
        ),
        Entry::opt(
            "iter",
            Value::Positive,
            "Specify the iteration count for encryption and MAC",
        ),
        Entry::flag("noiter", "Don't use encryption iteration"),
        Entry::flag("nomaciter", "Don't use MAC iteration)"),
        Entry::flag("maciter", "Unused, kept for backwards compatibility"),
        Entry::opt(
            "macsaltlen",
            Value::Positive,
            "Specify the salt len for MAC",
        ),
        Entry::flag("nomac", "Don't generate MAC"),
        Entry::opt(
            "jdktrust",
            Value::Str,
            "Mark certificate in PKCS#12 store as trusted for JDK compatibility",
        ),
    ],
};

/// The iteration count of the encryption and the MAC when no option sets
/// it, and the MAC salt length.
const DEFAULT_ITERATIONS: u32 = 2048;
const DEFAULT_SALT_LEN: u32 = 16;

/// How `-keypbe` or `-certpbe` asks for a part to be encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pbe {
    /// `NONE`: written in the clear.
    Clear,
    /// A PKCS #12 scheme over Triple DES.
    Pkcs12(Pkcs12PbeCipher),
    /// PBES2 with PBKDF2 and this cipher.
    Pbes2(Pbes2Cipher),
    /// Any other object: the oracle takes its name, and fails to make the
    /// file when a part is to be encrypted under it, with `Error creating
    /// PKCS12 structure`.
    Refused,
}

impl Pbe {
    /// The scheme a `-keypbe` or `-certpbe` value names, as the oracle
    /// looks it up: `NONE`, or any object it knows, by short name, long
    /// name or dotted object identifier, with case significant. Of the
    /// schemes and ciphers the oracle writes, oxi-ssl writes the PKCS #12
    /// ones over Triple DES and PBES2 over every cipher [`Pbes2Cipher`]
    /// has; every other object is [`Pbe::Refused`]. `None` for a name the
    /// oracle does not know.
    fn parse(value: &[u8]) -> Option<Self> {
        use oxi_ssl::x509::name::{object_by_name, object_name};
        if value == b"NONE" {
            return Some(Self::Clear);
        }
        let text = std::str::from_utf8(value).ok()?;
        if let Some(cipher) = cfb_segments(text) {
            return Some(Self::Pbes2(cipher));
        }
        let oid = object_by_name(text)
            .or_else(|| text.parse().ok().filter(|oid| object_name(oid).is_some()));
        let Some(oid) = oid else {
            return objects::without_oid(text).then_some(Self::Refused);
        };
        if let Some(cipher) = Pkcs12PbeCipher::ALL
            .into_iter()
            .find(|cipher| cipher.oid() == oid)
        {
            return Some(Self::Pkcs12(cipher));
        }
        Some(
            Pbes2Cipher::ALL
                .into_iter()
                .find(|cipher| cipher.oid() == oid)
                .map_or(Self::Refused, Self::Pbes2),
        )
    }
}

/// AES's CFB8 and CFB1 by the names the oracle's object table gives them,
/// short (`AES-128-CFB8`) or long (`aes-128-cfb8`), case significant: they
/// have no object identifier, and the oracle writes PBES2 under them as
/// AES's CFB, as [`Pbes2Cipher::from_name`] reads them.
fn cfb_segments(text: &str) -> Option<Pbes2Cipher> {
    let upper = text.to_ascii_uppercase();
    let one_case = text == upper || text == text.to_ascii_lowercase();
    (one_case && (upper.ends_with("-CFB8") || upper.ends_with("-CFB1")))
        .then(|| Pbes2Cipher::from_name(text))
        .flatten()
}

/// The cipher option keys are written with when the file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputCipher {
    /// PBES2 under this cipher.
    Pbes2(Pbes2Cipher),
    /// A cipher the oracle takes here and oxi-ssl writes no key under: an
    /// authenticated or XTS cipher, ciphertext stealing, and the other
    /// modes PBES2 does not run, those with no object identifier. The oracle fails as it
    /// writes the first key, after the key's attributes, and so does
    /// oxi-ssl.
    Unwritable,
}

/// The MAC's iteration count as the options leave it: `-iter` sets it,
/// `-nomaciter` makes it 1, and `-nomac` drops the MAC; the last one wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacIterations {
    Count(u32),
    NoMac,
}

/// A `pkcs12` command line, read before any work is done.
#[derive(Default)]
struct Request<'a> {
    input: Option<&'a [u8]>,
    out: Option<&'a [u8]>,
    passin: Option<&'a [u8]>,
    passout: Option<&'a [u8]>,
    password: Option<&'a [u8]>,
    twopass: bool,
    nokeys: bool,
    nocerts: bool,
    noout: bool,
    legacy: bool,
    codecs: KeyCodecs,
    providers: Providers,
    random: RandomState,
    // Reading.
    info: bool,
    nomacver: bool,
    clcerts: bool,
    cacerts: bool,
    noenc: bool,
    /// The one option the table does not list, which names the cipher
    /// keys are written with.
    cipher_name: Option<&'a [u8]>,
    cipher: Option<OutputCipher>,
    // Writing.
    export: bool,
    inkey: Option<&'a [u8]>,
    certfile: Option<&'a [u8]>,
    passcerts: Option<&'a [u8]>,
    chain: bool,
    untrusted: Option<&'a [u8]>,
    trust: Trust<'a>,
    /// The trust options given, for the warnings without `-export`.
    trust_given: Vec<&'static str>,
    name: Option<&'a [u8]>,
    canames: Vec<&'a [u8]>,
    csp: Option<&'a [u8]>,
    lmk: bool,
    key_usage: Option<KeyUsage>,
    keypbe: Option<Pbe>,
    certpbe: Option<Pbe>,
    macalg: Option<&'a [u8]>,
    pbmac1: bool,
    pbmac1_md: Option<&'a [u8]>,
    /// Whether `-iter` or `-noiter` was given, and the encryption's count.
    iter_given: bool,
    iterations: Option<u32>,
    mac_iterations: Option<MacIterations>,
    macsaltlen: Option<u32>,
    jdktrust: Option<&'a [u8]>,
}

impl Request<'_> {
    fn iterations(&self) -> u32 {
        self.iterations.unwrap_or(DEFAULT_ITERATIONS)
    }

    fn mac_iterations(&self) -> MacIterations {
        self.mac_iterations
            .unwrap_or(MacIterations::Count(DEFAULT_ITERATIONS))
    }

    fn macsaltlen(&self) -> u32 {
        self.macsaltlen.unwrap_or(DEFAULT_SALT_LEN)
    }
}

/// The passphrases the options gave: the PKCS #12 file's, the key's and,
/// writing, the certificate files'.
struct Passwords {
    /// Reading, the file's; writing, the input key's.
    input: Option<Passphrase>,
    /// Reading, what keys are written under; writing, the file's.
    output: Option<Passphrase>,
    /// Writing, `-passcerts`: what opens a `-certfile` that is PKCS #12.
    certs: Option<Passphrase>,
}

/// Runs `pkcs12`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let request = match parse(args, io) {
        Ok(request) => request,
        Err(code) => return code,
    };
    let code = start(&request, io).unwrap_or_else(|code| code);
    request.random.finish(code, io)
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error(SPEC.command, &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Request<'a>, u8> {
    let mut request = Request::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => match request.cipher_name.take() {
                None => {
                    // The last of -noenc and a cipher option wins.
                    request.cipher_name = Some(name);
                    request.noenc = false;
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
        if request.random.take(opt, Some(value)) {
            continue;
        }
        if request.trust.option(opt, value) {
            request.trust_given.push(opt);
            continue;
        }
        match opt {
            "in" => request.input = Some(value),
            "out" => request.out = Some(value),
            "passin" => request.passin = Some(value),
            "passout" => request.passout = Some(value),
            "password" => request.password = Some(value),
            "twopass" => request.twopass = true,
            "nokeys" => request.nokeys = true,
            "nocerts" => request.nocerts = true,
            "noout" => request.noout = true,
            "legacy" => request.legacy = true,
            "provider" => request.providers.load(SPEC.command, value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = request.codecs.provparam(value) {
                    say!(io.stderr, "pkcs12: ", line);
                    return Err(1);
                }
            }
            "info" => request.info = true,
            "nomacver" => request.nomacver = true,
            "clcerts" => request.clcerts = true,
            "cacerts" => request.cacerts = true,
            "noenc" | "nodes" => request.noenc = true,
            "export" => request.export = true,
            "inkey" => request.inkey = Some(value),
            "certfile" => request.certfile = Some(value),
            "passcerts" => request.passcerts = Some(value),
            "chain" => request.chain = true,
            "untrusted" => request.untrusted = Some(value),
            "name" => request.name = Some(value),
            "caname" => request.canames.push(value),
            "CSP" => request.csp = Some(value),
            "LMK" => request.lmk = true,
            "keyex" => request.key_usage = Some(KeyUsage::Exchange),
            "keysig" => request.key_usage = Some(KeyUsage::Signature),
            "keypbe" | "certpbe" => {
                let Some(pbe) = Pbe::parse(value) else {
                    say!(io.stderr, "Unknown PBE algorithm ", value);
                    return Err(fail(&ParseError::Incomplete, io));
                };
                if opt == "keypbe" {
                    request.keypbe = Some(pbe);
                } else {
                    request.certpbe = Some(pbe);
                }
            }
            "descert" => request.certpbe = Some(Pbe::Pkcs12(Pkcs12PbeCipher::DesEde3Cbc)),
            "macalg" => request.macalg = Some(value),
            "pbmac1_pbkdf2" => request.pbmac1 = true,
            "pbmac1_pbkdf2_md" => request.pbmac1_md = Some(value),
            "iter" => {
                let count = count(value);
                request.iter_given = true;
                request.iterations = Some(count);
                request.mac_iterations = Some(MacIterations::Count(count));
            }
            "noiter" => {
                request.iter_given = true;
                request.iterations = Some(1);
            }
            "nomaciter" => request.mac_iterations = Some(MacIterations::Count(1)),
            // -nomac also writes certificates in the clear, as -certpbe
            // NONE does where it stands, even when a later -iter or
            // -nomaciter brings the MAC back.
            "nomac" => {
                request.certpbe = Some(Pbe::Clear);
                request.mac_iterations = Some(MacIterations::NoMac);
            }
            "macsaltlen" => request.macsaltlen = Some(count(value)),
            "jdktrust" => request.jdktrust = Some(value),
            // -maciter is kept for scripts and does nothing; -provider-path
            // names where providers load from, and oxi-ssl loads none.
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
    // The -rand files load before the cipher is looked up.
    request.random.load(io)?;
    if let Some(name) = request.cipher_name {
        request.cipher = Some(match write::cipher(name) {
            Some(cipher) => OutputCipher::Pbes2(cipher),
            None if Lookup::find(name) != Lookup::Unknown => OutputCipher::Unwritable,
            None => return Err(fail(&ParseError::UnknownCipher(name.to_vec()), io)),
        });
    }
    Ok(request)
}

/// A positive integer option's value, which the option table checked.
fn count(value: &[u8]) -> u32 {
    crate::opts::integer(value)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(1)
}

/// The warnings, checks and passphrases both modes start with, then the
/// mode's work.
fn start(request: &Request<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    warn_ignored(request, io);
    if request.twopass {
        let (given, options) = if request.export {
            (request.passout, "-passout or -password")
        } else {
            (request.passin, "-passin or -password")
        };
        if given.is_some() || request.password.is_some() {
            say!(io.stderr, "Option -twopass cannot be used with ", options);
            return Err(1);
        }
    }
    let (passin, passout) = if request.export {
        (request.passin, request.password.or(request.passout))
    } else {
        (request.password.or(request.passin), request.passout)
    };
    let fetched =
        pass::fetch(SPEC.command, passin, passout, pass::PASSWORDS_FAILURE, io).map_err(|_| 1u8)?;
    let mut passwords = Passwords {
        input: fetched.input,
        output: fetched.output,
        certs: None,
    };
    if request.export {
        passwords.certs = pass::fetch(
            SPEC.command,
            request.passcerts,
            None,
            "Error getting certificate file password",
            io,
        )
        .map_err(|_| 1u8)?
        .input;
        Ok(export::run(request, passwords, io))
    } else {
        Ok(import::run(request, passwords, io))
    }
}

/// Warns of each option the mode ignores, in the oracle's order.
fn warn_ignored(request: &Request<'_>, io: &mut Io<'_>) {
    if request.export {
        for (given, name) in [
            (request.info, "-info"),
            (request.nomacver, "-nomacver"),
            (request.clcerts, "-clcerts"),
            (request.cacerts, "-cacerts"),
        ] {
            if given {
                say!(io.stderr, "Warning: ", name, " option ignored with -export");
            }
        }
        if let Some(name) = request.cipher_name {
            say!(
                io.stderr,
                "Warning: output encryption option -",
                name,
                " ignored with -export"
            );
        }
        return;
    }
    let mut ignored: Vec<String> = Vec::new();
    for (given, name) in [
        (request.inkey.is_some(), "inkey"),
        (request.certfile.is_some(), "certfile"),
        (request.passcerts.is_some(), "passcerts"),
        (request.chain, "chain"),
        (request.untrusted.is_some(), "untrusted"),
    ] {
        if given {
            ignored.push(format!("-{name}"));
        }
    }
    for name in [
        "CAfile",
        "CApath",
        "CAstore",
        "no-CAfile",
        "no-CApath",
        "no-CAstore",
    ] {
        if request.trust_given.contains(&name) {
            ignored.push(format!("-{name}"));
        }
    }
    let mac = request.mac_iterations();
    for (given, name) in [
        (request.name.is_some(), "-name"),
        (!request.canames.is_empty(), "-caname"),
        (request.csp.is_some(), "-CSP"),
        (request.lmk, "-LMK"),
        (request.key_usage == Some(KeyUsage::Exchange), "-keyex"),
        (request.key_usage == Some(KeyUsage::Signature), "-keysig"),
        (request.keypbe.is_some(), "-keypbe"),
        (
            !matches!(request.certpbe, None | Some(Pbe::Clear)),
            "-certpbe and -descert",
        ),
        (request.macalg.is_some(), "-macalg"),
        (request.iter_given, "-iter and -noiter"),
        (mac == MacIterations::Count(1), "-nomaciter"),
        // A -certpbe or -descert after -nomac silences its warning.
        (
            mac == MacIterations::NoMac && request.certpbe == Some(Pbe::Clear),
            "-nomac",
        ),
        (request.macsaltlen() != DEFAULT_SALT_LEN, "-macsaltlen"),
    ] {
        if given {
            ignored.push(name.to_string());
        }
    }
    for name in ignored {
        say!(
            io.stderr,
            "Warning: ",
            name,
            " option ignored without -export"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::Pbe;
    use crate::commands::testing::run;
    use oxi_ssl::pkcs::Pbes2Cipher;
    use oxi_ssl::pkcs::pkcs12::Pkcs12PbeCipher;

    /// A file of the PKCS #12 oracle fixtures.
    fn fixture(parts: &[&str]) -> String {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("oxi-ssl-conformance")
            .join("vectors")
            .join("oracle")
            .join("4.1.1")
            .join("pkcs12");
        parts
            .iter()
            .fold(base, |path, part| path.join(part))
            .display()
            .to_string()
    }

    #[cfg(unix)]
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("oxi-ssl-pkcs12-{name}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn pbe_names_are_looked_up_with_their_case() {
        assert_eq!(Pbe::parse(b"NONE"), Some(Pbe::Clear));
        assert_eq!(Pbe::parse(b"none"), None);
        assert_eq!(
            Pbe::parse(b"PBE-SHA1-2DES"),
            Some(Pbe::Pkcs12(Pkcs12PbeCipher::DesEdeCbc))
        );
        assert_eq!(
            Pbe::parse(b"pbeWithSHA1And3-KeyTripleDES-CBC"),
            Some(Pbe::Pkcs12(Pkcs12PbeCipher::DesEde3Cbc))
        );
        assert_eq!(
            Pbe::parse(b"aes-192-cbc"),
            Some(Pbe::Pbes2(Pbes2Cipher::Aes192Cbc))
        );
        assert_eq!(
            Pbe::parse(b"2.16.840.1.101.3.4.1.42"),
            Some(Pbe::Pbes2(Pbes2Cipher::Aes256Cbc))
        );
        assert_eq!(
            Pbe::parse(b"DES-EDE3-CBC"),
            Some(Pbe::Pbes2(Pbes2Cipher::DesEde3Cbc))
        );
        assert_eq!(
            Pbe::parse(b"camellia-256-cbc"),
            Some(Pbe::Pbes2(Pbes2Cipher::Camellia256Cbc))
        );
        assert_eq!(
            Pbe::parse(b"ARIA-128-CBC"),
            Some(Pbe::Pbes2(Pbes2Cipher::Aria128Cbc))
        );
        for (name, cipher) in [
            ("AES-128-OFB", Pbes2Cipher::Aes128Ofb),
            ("camellia-192-ctr", Pbes2Cipher::Camellia192Ctr),
            ("id-aes256-wrap-pad", Pbes2Cipher::Aes256WrapPad),
            ("aes-128-cfb8", Pbes2Cipher::Aes128Cfb),
            ("AES-192-CFB1", Pbes2Cipher::Aes192Cfb),
        ] {
            assert_eq!(
                Pbe::parse(name.as_bytes()),
                Some(Pbe::Pbes2(cipher)),
                "{name}"
            );
        }
        for unknown in [
            "aes256",
            "Aes-128-cbc",
            "Aes-128-Cfb8",
            "Aes-128-ctr",
            "AES-128-WRAP",
            "pbe-sha1-3des",
            "1.2.3.4",
        ] {
            assert_eq!(Pbe::parse(unknown.as_bytes()), None, "{unknown}");
        }
        // Any other object the oracle knows, with an identifier or without.
        for refused in [
            "camellia-128-cfb8",
            "aes-128-ctr",
            "ChaCha20",
            "sha256",
            "2.5.4.3",
            "PBE-SHA1-RC2-40",
            "PBES2",
        ] {
            assert_eq!(
                Pbe::parse(refused.as_bytes()),
                Some(Pbe::Refused),
                "{refused}"
            );
        }
    }

    /// A friendly name that is not UTF-8 fails the export where the safes
    /// are made, as the oracle's does, after the password is read.
    #[test]
    fn a_name_that_is_not_utf8_fails_the_export() {
        let cert = fixture(&["keys", "P-256", "cert.pem"]);
        let key = fixture(&["keys", "P-256", "key.pem"]);
        let mut args: Vec<Vec<u8>> = [
            "-export", "-in", &cert, "-inkey", &key, "-nomac", "-keypbe", "NONE", "-certpbe",
            "NONE", "-passout", "pass:x", "-name",
        ]
        .iter()
        .map(|arg| arg.as_bytes().to_vec())
        .collect();
        args.push(b"caf\xe9".to_vec());
        let mut stdin: &[u8] = b"";
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = super::run(
            &args,
            &mut crate::Io {
                stdin: crate::Stdin::new(&mut stdin),
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        assert_eq!(
            (code, out.len(), String::from_utf8_lossy(&err).into_owned()),
            (
                1,
                0,
                "Error creating PKCS12 structure for (null)\n".to_string()
            )
        );
    }

    /// Both modes write their output for its owner only: a file of keys,
    /// and a PKCS #12 file, whose keys may be in the clear.
    #[cfg(unix)]
    #[test]
    fn outputs_are_written_for_their_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("modes");
        let p12 = dir.join("out.p12").display().to_string();
        let pem = dir.join("out.pem").display().to_string();
        let cert = fixture(&["keys", "P-256", "cert.pem"]);
        let key = fixture(&["keys", "P-256", "key.pem"]);
        let exported = run(
            &[
                "pkcs12", "-export", "-in", &cert, "-inkey", &key, "-nomac", "-keypbe", "NONE",
                "-certpbe", "NONE", "-passout", "pass:x", "-out", &p12,
            ],
            b"",
        );
        let read = run(
            &[
                "pkcs12", "-in", &p12, "-passin", "pass:x", "-nokeys", "-out", &pem,
            ],
            b"",
        );
        let mode = |path: &str| {
            std::fs::metadata(path)
                .map(|meta| meta.permissions().mode() & 0o777)
                .ok()
        };
        let modes = (mode(&p12), mode(&pem));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            (exported.0, read.0, modes),
            (0, 0, (Some(0o600), Some(0o600))),
            "{}{}",
            exported.2,
            read.2
        );
    }
    /// pkcs12 reads its input, -export's certificates from stdin, and a
    /// -certfile store through the capped reader: past 16 MiB each holds
    /// nothing, as 4.1.1 finds nothing in a 17 MiB file of zeros or a FIFO
    /// of them, and gives 4.1.1's own line, or for pkcs12 -in only its error
    /// stack, as for any file that is not PKCS #12; each read stops at the
    /// bound.
    #[test]
    fn long_inputs_hold_nothing() {
        use crate::keys::file::flood::{self, TAKEN};

        fn strs(args: &[String]) -> Vec<&str> {
            args.iter().map(String::as_str).collect()
        }

        let cert = fixture(&["keys", "P-256", "cert.pem"]);
        let key = fixture(&["keys", "P-256", "key.pem"]);
        let p12 = std::fs::read(fixture(&["files", "2des-3des.p12"])).expect("fixture");
        let pem = std::fs::read(&cert).expect("fixture");
        let big_p12 = flood::oversized("pkcs12-long-in", &p12);
        let big_pem = flood::oversized("pkcs12-long-certs", &pem);
        let out = flood::file("pkcs12-long-out", b"");
        let export = |input: Option<&str>, certfile: Option<&str>| {
            let mut args = vec!["pkcs12", "-export", "-inkey", &key, "-nomac"];
            args.extend(input.map_or(vec![], |input| vec!["-in", input]));
            args.extend(certfile.map_or(vec![], |file| vec!["-certfile", file]));
            args.extend([
                "-passout",
                "pass:x",
                "-out",
                out.to_str().unwrap_or_default(),
            ]);
            args.into_iter().map(str::to_string).collect::<Vec<_>>()
        };
        let import = |name: &str| run(&["pkcs12", "-in", name, "-passin", "pass:x", "-noout"], b"");
        let undecodable = (1, String::new(), String::new());
        let none_from = |what: &str, name: &str| {
            let line = format!("Could not find or decode {what} from {name}\n");
            (1, String::new(), line)
        };
        assert_eq!(import(&big_p12.name()), undecodable);
        let (code, stdout, stderr, taken) = flood::run(&["pkcs12", "-passin", "pass:x", "-noout"]);
        assert_eq!((code, stdout, stderr), undecodable);
        assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        let certs = "certificates from -in file";
        let extra = "extra certificates from -certfile";
        assert_eq!(
            run(&strs(&export(Some(&big_pem.name()), None)), b""),
            none_from(certs, &big_pem.name())
        );
        assert_eq!(
            run(&strs(&export(Some(&cert), Some(&big_pem.name()))), b""),
            none_from(extra, &big_pem.name())
        );
        let (code, stdout, stderr, taken) = flood::run(&strs(&export(None, None)));
        assert_eq!((code, stdout, stderr), none_from(certs, "<stdin>"));
        assert!(taken <= TAKEN, "{taken} bytes of stdin taken");
        #[cfg(unix)]
        {
            assert_eq!(import("/dev/zero"), undecodable);
            let certfile = export(Some(&cert), Some("/dev/zero"));
            assert_eq!(run(&strs(&certfile), b""), none_from(extra, "/dev/zero"));
            let (fifo, writer) = flood::fifo("pkcs12-long-fifo-in");
            assert_eq!(import(&fifo.name()), undecodable);
            flood::assert_stopped(writer);
            let (fifo, writer) = flood::fifo("pkcs12-long-fifo-certfile");
            let certfile = export(Some(&cert), Some(&fifo.name()));
            assert_eq!(run(&strs(&certfile), b""), none_from(extra, &fifo.name()));
            flood::assert_stopped(writer);
        }
    }
}
