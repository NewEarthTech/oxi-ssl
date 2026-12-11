//! `-newkey`: the key a new request is made with, and `-keyout`, where it
//! is written.
//!
//! The argument is `[rsa:]BITS`, an algorithm name, `ALG:FILE` with a
//! parameter file or a certificate whose key gives the parameters, or
//! `param:FILE`; as the oracle reads it, any prefix of `param`, the empty
//! one included, names a parameter file, and any algorithm takes a number
//! after its colon as the bits it reports. Without `-newkey` the key is
//! RSA of `default_bits`, or 2,048 bits.

use oxi_ssl::asn1::{ObjectIdentifier, Reader};
use oxi_ssl::pkcs::{KeyAlgorithm, Pbes2Cipher, PrivateKey, PublicKey};
use oxi_ssl::x509::Certificate;
use zeroize::Zeroizing;

use super::{Request, Settings, Stop, ciphers, config_value};
use crate::Io;
use crate::commands::genpkey;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, Output, create_output, read_input};
use crate::keys::pass::{self, NewPassphrase};
use crate::keys::table::KeyType;
use crate::keys::write::{self, Encoding};
use crate::opts;

/// The key a parameter file or certificate describes: its algorithm, the
/// EC curve when it has one, and its size in bits.
struct Parameters {
    algorithm: KeyAlgorithm,
    curve: Option<&'static str>,
    bits: usize,
}

/// The oracle's default RSA size.
const DEFAULT_BITS: &[u8] = b"2048";

/// Makes the new key, saying so under `-verbose`.
pub(super) fn generate(
    request: &Request<'_>,
    settings: &Settings,
    _codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<PrivateKey, Stop> {
    let default_bits = config_value(settings, b"default_bits").unwrap_or(DEFAULT_BITS);
    let spec: &[u8] = request.newkey.unwrap_or(b"");
    let (name, bits, parameters): (Vec<u8>, Vec<u8>, Option<Parameters>) =
        if request.newkey.is_none() {
            (b"RSA".to_vec(), default_bits.to_vec(), None)
        } else if spec.first().is_some_and(u8::is_ascii_digit) {
            (b"RSA".to_vec(), spec.to_vec(), None)
        } else {
            let (alg, rest) = match spec.iter().position(|&byte| byte == b':') {
                Some(colon) => (&spec[..colon], Some(&spec[colon + 1..])),
                None => (spec, None),
            };
            if b"param".starts_with(alg) {
                let Some(path) = rest else {
                    say!(
                        io.stderr,
                        "Parameter file requested but no path given: ",
                        spec
                    );
                    return Err(Stop(1));
                };
                let parameters = read_parameters(path, io)?;
                let name = parameters.algorithm.name().as_bytes().to_vec();
                let bits = parameters.bits.to_string().into_bytes();
                (name, bits, Some(parameters))
            } else {
                match rest {
                    Some(rest) if !rest.is_empty() && rest.iter().all(u8::is_ascii_digit) => {
                        (alg.to_vec(), rest.to_vec(), None)
                    }
                    Some(path) => {
                        let parameters = read_parameters(path, io)?;
                        let bits = parameters.bits.to_string().into_bytes();
                        (alg.to_vec(), bits, Some(parameters))
                    }
                    None => (alg.to_vec(), default_bits.to_vec(), None),
                }
            }
        };
    let Some(key_type) = std::str::from_utf8(&name).ok().and_then(KeyType::find) else {
        say!(io.stderr, "Error allocating keygen context");
        return Err(Stop(1));
    };
    let algorithm = key_type.algorithm;
    let mut pkeyopts: Vec<Vec<u8>> = Vec::new();
    if let Some(parameters) = &parameters {
        let family = |algorithm: KeyAlgorithm| match algorithm {
            KeyAlgorithm::RsaPss => KeyAlgorithm::Rsa,
            other => other,
        };
        if family(parameters.algorithm) != family(algorithm) {
            say!(io.stderr, "Key type does not match parameters");
            return Err(Stop(1));
        }
        if let Some(curve) = parameters.curve {
            pkeyopts.push([&b"ec_paramgen_curve:"[..], curve.as_bytes()].concat());
        }
    } else if request.no_algorithms {
        // A key made from parameters takes their algorithm; one made by
        // name is fetched under the -propquery, and without the default
        // provider's algorithms there is none.
        say!(io.stderr, "Error allocating keygen context");
        return Err(Stop(1));
    }
    if matches!(algorithm, KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss) {
        pkeyopts.push([&b"rsa_keygen_bits:"[..], &bits].concat());
    }
    let given: Vec<&[u8]> = request.pkeyopts.clone();
    let mut all: Vec<&[u8]> = pkeyopts.iter().map(Vec::as_slice).collect();
    all.extend(given);
    let params = genpkey::keygen_params(algorithm, &all).map_err(|opt| {
        if pkeyopts.iter().any(|own| own.as_slice() == opt) {
            say!(io.stderr, "Error setting keysize");
        } else {
            say!(io.stderr, "Key parameter error \"", opt, "\"");
        }
        Stop(1)
    })?;
    if request.verbose {
        say!(io.stderr, "Generating ", name, " key with ", bits, " bits");
    }
    genpkey::new_key(algorithm, &params).ok_or_else(|| {
        say!(io.stderr, "req: Error generating ", name, " key");
        Stop(1)
    })
}

/// The parameters of `path`: EC parameters in PEM, or a certificate's key.
fn read_parameters(path: &[u8], io: &mut Io<'_>) -> Result<Parameters, Stop> {
    let read = std::fs::File::open(opts::path(path)).and_then(|file| read_input(file, 0));
    let Ok(bytes) = read else {
        say!(io.stderr, "Cannot open parameter file ", path);
        return Err(Stop(1));
    };
    parameters_in(&bytes).ok_or_else(|| {
        say!(io.stderr, "Error reading parameter file ", path);
        Stop(1)
    })
}

fn parameters_in(bytes: &[u8]) -> Option<Parameters> {
    if let Ok(blocks) = oxi_ssl::pem::decode_all(bytes) {
        for block in blocks {
            if block.label() == "EC PARAMETERS" {
                return curve_parameters(block.contents());
            }
            if let Ok(certificate) = Certificate::from_der(block.contents()) {
                return key_parameters(&certificate.public_key().ok()?);
            }
        }
    }
    let certificate = Certificate::from_der(bytes).ok()?;
    key_parameters(&certificate.public_key().ok()?)
}

/// ECParameters holding a named curve (RFC 5480 section 2.1.1).
fn curve_parameters(der: &[u8]) -> Option<Parameters> {
    let mut reader = Reader::new(der);
    let curve: ObjectIdentifier = reader.read().ok()?;
    reader.finish().ok()?;
    let (name, bits) = match curve.to_string().as_str() {
        "1.2.840.10045.3.1.7" => ("P-256", 256),
        "1.3.132.0.34" => ("P-384", 384),
        "1.3.132.0.35" => ("P-521", 521),
        _ => return None,
    };
    Some(Parameters {
        algorithm: KeyAlgorithm::Ec,
        curve: Some(name),
        bits,
    })
}

fn key_parameters(key: &PublicKey) -> Option<Parameters> {
    let algorithm = key.algorithm();
    let (curve, bits) = match key {
        PublicKey::Rsa(rsa) | PublicKey::RsaPss { key: rsa, .. } => (None, rsa.bits()),
        PublicKey::Ec { key: ec, .. } => {
            let curve = ec.curve();
            let bits = match curve.name() {
                "prime256v1" => 256,
                "secp384r1" => 384,
                _ => 521,
            };
            (Some(curve.nist_name()), bits)
        }
        PublicKey::Ed25519(_) | PublicKey::X25519(_) => (None, 256),
        PublicKey::Ed448(_) | PublicKey::X448(_) => (None, 456),
        _ => (None, 0),
    };
    Some(Parameters {
        algorithm,
        curve,
        bits,
    })
}

/// How the new key is written: in the clear, under PBES2, or under a
/// cipher the oracle takes and its default provider has that PBES2 does
/// not run, which fails once the passphrase is read.
#[derive(Clone, Copy)]
enum KeyCipher {
    Clear,
    Pbes2(Pbes2Cipher),
    Unwritable,
}

/// Writes `key` to `-keyout`, the `default_keyfile`, or stdout, encrypted
/// unless `encrypt` is off, then prints the oracle's `-----` line. The
/// file's name when it wrote to one. A cipher PBES2 does not run leaves
/// the output made and empty, as the oracle leaves it ([`super::ciphers`]).
pub(super) fn write(
    request: &Request<'_>,
    settings: &Settings,
    key: &PrivateKey,
    encrypt: bool,
    passout: Option<&[u8]>,
    codecs: &KeyCodecs,
    io: &mut Io<'_>,
) -> Result<Option<Vec<u8>>, Stop> {
    let path = request
        .keyout
        .or_else(|| config_value(settings, b"default_keyfile"));
    if request.verbose {
        match path {
            Some(path) => say!(io.stdout, "Writing private key to '", path, "'"),
            None => say!(io.stdout, "Writing private key to stdout"),
        }
    }
    let mut output = create_output(path, Access::Private, Some("req"), io).map_err(|_| Stop(1))?;
    let cipher = match (encrypt, request.cipher) {
        (false, _) => KeyCipher::Clear,
        (true, None) => KeyCipher::Pbes2(Pbes2Cipher::Aes256Cbc),
        (true, Some(name)) => match write::cipher(name) {
            Some(cipher) => KeyCipher::Pbes2(cipher),
            None if ciphers::fetched(name) => KeyCipher::Unwritable,
            None => return Err(Stop(1)),
        },
    };
    let passphrase: Option<Zeroizing<Vec<u8>>> = match (cipher, passout) {
        (KeyCipher::Clear, _) => None,
        (_, Some(given)) => Some(Zeroizing::new(given.to_vec())),
        (_, None) => Some(pass::prompt_output(NewPassphrase::Pem, "-passout", io).ok_or(Stop(1))?),
    };
    let cipher = match cipher {
        KeyCipher::Clear => None,
        KeyCipher::Pbes2(cipher) => Some(cipher),
        KeyCipher::Unwritable => return Err(Stop(1)),
    };
    let encoding = Encoding {
        der: false,
        traditional: false,
        encryption: cipher.zip(passphrase.as_deref().map(Vec::as_slice)),
    };
    let encoded = write::encode_private(key, &encoding, codecs).ok_or(Stop(1))?;
    if let Err(error) = output.write_all(&encoded, io.stdout) {
        return Err(Stop(output.failed("req", &error, io.stderr)));
    }
    say!(io.stderr, "-----");
    Ok(match output {
        Output::File(_, name) => Some(name.to_vec()),
        Output::Stdout => None,
    })
}
