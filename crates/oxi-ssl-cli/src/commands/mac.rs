//! `mac`: the message authentication code of a file or of stdin
//! (openssl-mac(1)).
//!
//! As the oracle orders it: the key sources among the `-macopt`s are read
//! (see `params::key_sources`); the MAC is looked up by name; every
//! `-macopt`, `-cipher` and `-digest` is read, in the order given, as one
//! of the MAC's parameters; the parameters are set, where a repeated name, an unknown
//! digest or cipher, or a key of the wrong length fails as `MAC parameter
//! error`; the input and the output open; the MAC starts, which fails
//! without a key; and the input is read to its end. The MAC prints in
//! uppercase hex on one line, or as bytes with `-binary`.
//!
//! GMAC with no IV draws a random one, as the oracle does.
//!
//! CMAC runs over the CBC ciphers `enc` knows: AES, ARIA and Camellia, and
//! Triple DES with three keys or two, over its 8-byte blocks. It takes the
//! stitched AES-CBC-HMAC names as their AES-CBC cipher, as the oracle does
//! (ADR 0013): there is no stitched cipher here, only the name.
//!
//! Not here: the provider options other than `-provider default`,
//! `-provider-path` and `-provparam`.

use std::io::Read;

use oxi_ssl::hash::{
    Algorithm, Blake2b512, Blake2bMac, Blake2s256, Blake2sMac, Digest, Hmac, Keccak224, Keccak256,
    Keccak384, Keccak512, Kmac128, Kmac256, Mac, Md5, Md5Sha1, Ripemd160, Sha1, Sha3_224, Sha3_256,
    Sha3_384, Sha3_512, Sha224, Sha256, Sha256_192, Sha384, Sha512, Sha512_224, Sha512_256,
    SipHash,
};
use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl::symm::{
    Aes, AesGcm, Aria, BlockCipher, Camellia, Cmac, Cmac64, DesEde, DesEde3, Poly1305,
};
use zeroize::Zeroizing;

use super::enc::cipher::{Family, Lookup, Mode};
use super::params::{self, Given, Kind, Providers, Settable};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, Input, create_output, open_input};
use crate::opts::{Entry, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "mac",
    usage: "[options] mac_name",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("macopt", Value::Str, "MAC algorithm parameters in n:v form"),
        Entry::opt("cipher", Value::Str, "Cipher"),
        Entry::opt("digest", Value::Str, "Digest"),
        Entry::Note(SEE_ALSO),
        Entry::Section("Input options"),
        Entry::opt("in", Value::InFile, "Input file to MAC (default is stdin)"),
        Entry::Section("Output options"),
        Entry::opt(
            "out",
            Value::OutFile,
            "Output to filename rather than stdout",
        ),
        Entry::flag("binary", "Output in binary format (default is hexadecimal)"),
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
        Entry::Param("mac_name", "MAC algorithm"),
    ],
};

/// The help line the oracle prints under `-digest`, which names no option.
const SEE_ALSO: &str = "See 'PARAMETER NAMES' in the EVP_MAC_ docs";

/// A `mac` command line, read before any work is done.
#[derive(Debug, Default)]
struct MacRequest<'a> {
    name: &'a [u8],
    options: params::Options<'a>,
    input: Option<&'a [u8]>,
    out: Option<&'a [u8]>,
    binary: bool,
    providers: Providers,
}

/// The MACs, by the names the oracle lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacKind {
    Hash(Mac),
    Cmac,
    Gmac,
    Poly1305,
}

impl MacKind {
    fn find(name: &[u8]) -> Option<Self> {
        let name = std::str::from_utf8(name).ok()?;
        if let Some(mac) = Mac::from_name(name) {
            return Some(Self::Hash(mac));
        }
        [
            ("CMAC", Self::Cmac),
            ("GMAC", Self::Gmac),
            ("1.0.9797.3.4", Self::Gmac),
            ("POLY1305", Self::Poly1305),
        ]
        .into_iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, kind)| kind)
    }

    /// The parameters the MAC takes, as the oracle's `-macopt` finds them,
    /// in the order 4.1.1's `list -verbose` prints them.
    fn settable(self) -> &'static [Settable] {
        const SIZE: Settable = ("size", Kind::Unsigned(64));
        match self {
            Self::Hash(Mac::Hmac) => &[
                ("digest", Kind::Text),
                ("properties", Kind::Text),
                ("key", Kind::Octets),
                ("tls-data-size", Kind::Unsigned(64)),
            ],
            Self::Cmac => &[
                ("cipher", Kind::Text),
                ("properties", Kind::Text),
                ("key", Kind::Octets),
            ],
            Self::Gmac => &[
                ("cipher", Kind::Text),
                ("properties", Kind::Text),
                ("key", Kind::Octets),
                ("iv", Kind::Octets),
            ],
            Self::Hash(Mac::Kmac128 | Mac::Kmac256) => &[
                ("xof", Kind::Signed(32)),
                SIZE,
                ("key", Kind::Octets),
                ("custom", Kind::Octets),
            ],
            Self::Poly1305 => &[("key", Kind::Octets)],
            Self::Hash(Mac::SipHash) => &[
                SIZE,
                ("key", Kind::Octets),
                ("c-rounds", Kind::Unsigned(32)),
                ("d-rounds", Kind::Unsigned(32)),
            ],
            Self::Hash(_) => &[
                SIZE,
                ("key", Kind::Octets),
                ("custom", Kind::Octets),
                ("salt", Kind::Octets),
            ],
        }
    }
}

/// The most bytes a MAC may print, as the oracle limits KMAC's `size`.
const MAX_OUTPUT: i128 = 8192;

/// The parameters the MAC `name` takes, by any name the oracle lists for
/// it, as `list -verbose` shows them.
pub(super) fn settable(name: &[u8]) -> Option<&'static [Settable]> {
    MacKind::find(name).map(MacKind::settable)
}

/// Runs `mac`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| compute(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("mac", &SPEC, error, io)
}

/// Says `line` and the usage hint, as the oracle refuses a name.
fn refuse(line: &[u8], io: &mut Io<'_>) -> u8 {
    say!(io.stderr, line);
    say!(io.stderr, "mac: Use -help for summary.");
    1
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<MacRequest<'a>, u8> {
    let mut request = MacRequest::default();
    let mut codecs = KeyCodecs::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => return Err(fail(&ParseError::Unknown(name.to_vec()), io)),
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        match opt {
            "macopt" => request.options.text(value),
            "cipher" => request.options.named("cipher", value),
            "digest" => request.options.named("digest", value),
            "in" => request.input = Some(value),
            "out" => request.out = Some(value),
            "binary" => request.binary = true,
            "provider" => request.providers.load("mac", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "mac: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    let mut params = parser.params().into_iter();
    let Some(name) = params.next() else {
        say!(io.stderr, "mac: Missing argument: MAC name");
        return Err(fail(&ParseError::Incomplete, io));
    };
    if let Some(extra) = params.next() {
        say!(
            io.stderr,
            "mac: Extra argument after MAC name: \"",
            extra,
            "\""
        );
        return Err(fail(&ParseError::Incomplete, io));
    }
    request.name = name;
    Ok(request)
}

fn compute(request: &MacRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let texts = request.options.texts(true, &mut io.stdin).map_err(|line| {
        say!(io.stderr, line);
        1u8
    })?;
    let Some(kind) = MacKind::find(request.name).filter(|_| request.providers.fetch()) else {
        return Err(refuse(&[b"Invalid MAC name ", request.name].concat(), io));
    };
    let mut given = Vec::with_capacity(texts.len());
    for text in &texts {
        match params::from_text(text, kind.settable()) {
            Ok(param) => given.push(param),
            Err(error) => {
                say!(io.stderr, error.line(text));
                return Err(1);
            }
        }
    }
    let Some(setup) = Given::new(given).and_then(|given| Setup::new(kind, &given)) else {
        say!(io.stderr, "MAC parameter error");
        return Err(1);
    };
    let mut input = open_input(request.input, io).map_err(|_| 1u8)?;
    let mut out = create_output(request.out, Access::Public, None, io).map_err(|_| 1u8)?;
    let mut running = setup.start();
    if running.is_none() && setup.no_key == Stage::Init {
        say!(io.stderr, "EVP_MAC_Init failed");
        return Err(1);
    }
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match &mut input {
            Input::File(file) => file.read(&mut buffer),
            Input::Stdin { .. } => io.stdin.read(&mut buffer),
        };
        let failed = match read {
            Ok(0) => break,
            Ok(n) => match &mut running {
                Some(running) if !setup.tls_data => {
                    running.update(&buffer[..n]);
                    false
                }
                Some(_) => true,
                None => setup.no_key == Stage::Update,
            },
            Err(error) => error.kind() != std::io::ErrorKind::Interrupted,
        };
        if failed {
            say!(io.stderr, "EVP_MAC_update failed");
            return Err(1);
        }
    }
    let Some(mut running) = running else {
        say!(io.stderr, "EVP_MAC_final failed");
        return Err(1);
    };
    if setup.size > MAX_OUTPUT {
        say!(io.stderr, "output len is too large");
        return Err(1);
    }
    let tag = running.finish();
    let text = if request.binary {
        tag
    } else {
        let mut text = Zeroizing::new(Vec::with_capacity(tag.len() * 2 + 1));
        for &byte in tag.iter() {
            text.extend(super::hex_pair(byte).map(|digit| digit.to_ascii_uppercase()));
        }
        if request.out.is_none_or(|out| out == b"-") {
            text.push(b'\n');
        }
        text
    };
    match out.write_all(&text, io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("mac", &error, io.stderr)),
    }
}

/// A MAC with its parameters set and checked, waiting for its key or
/// started with it.
struct Setup {
    /// What the MAC starts as; `None` when no key was given.
    start: Option<Start>,
    /// The tag length.
    size: i128,
    /// Where the MAC fails when no key was given.
    no_key: Stage,
    /// HMAC's `tls-data-size`, which the oracle takes and then fails to
    /// update under, since its TLS record MAC is not what `mac` runs.
    tls_data: bool,
}

/// The step of the oracle's MAC that fails without a key: starting for
/// most, the first data for GMAC and Poly1305, and the end for SipHash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Init,
    Update,
    Final,
}

/// A keyed MAC, ready to start.
enum Start {
    Hmac(Algorithm, Zeroizing<Vec<u8>>),
    Cmac(Cipher, Zeroizing<Vec<u8>>),
    Gmac(Cipher, Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>),
    Kmac(Mac, Zeroizing<Vec<u8>>, Vec<u8>, bool),
    Poly1305(Zeroizing<Vec<u8>>),
    SipHash(Zeroizing<Vec<u8>>, u32, u32),
    Blake2(Mac, Zeroizing<Vec<u8>>, Vec<u8>, Vec<u8>),
}

/// The stitched AES-CBC-HMAC ciphers, by name, with the AES-CBC cipher
/// each one stands for where CMAC and KRB5KDF take a cipher (ADR 0013).
pub(super) const STITCHED: [(&str, &str); 4] = [
    ("AES-128-CBC-HMAC-SHA1", "AES-128-CBC"),
    ("AES-128-CBC-HMAC-SHA256", "AES-128-CBC"),
    ("AES-256-CBC-HMAC-SHA1", "AES-256-CBC"),
    ("AES-256-CBC-HMAC-SHA256", "AES-256-CBC"),
];

/// What `name` names, in any case, with a stitched name read as its
/// AES-CBC cipher.
pub(super) fn unstitched(name: &[u8]) -> Lookup {
    let aes_cbc = STITCHED
        .iter()
        .find(|(stitched, _)| stitched.as_bytes().eq_ignore_ascii_case(name))
        .map_or(name, |(_, aes_cbc)| aes_cbc.as_bytes());
    Lookup::find(aes_cbc)
}

/// A block cipher CMAC or GMAC runs over, by family and key length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cipher {
    family: Family,
    key_len: usize,
}

impl Cipher {
    /// The CBC cipher CMAC takes, by any name `enc` knows for it or a
    /// stitched name. A CBC-CTS name stands for its CBC cipher, as the
    /// oracle's CMAC runs only the block cipher.
    fn cbc(name: &[u8]) -> Option<Self> {
        match unstitched(name) {
            Lookup::Cipher(cipher)
                if matches!(cipher.mode, Mode::Cbc | Mode::Cts)
                    && cipher.family != Family::ChaCha20 =>
            {
                Some(Self {
                    family: cipher.family,
                    key_len: cipher.key_len,
                })
            }
            _ => None,
        }
    }

    /// The GCM cipher GMAC takes, by name or object identifier.
    fn gcm(name: &[u8]) -> Option<Self> {
        const GCM: &[(&str, Family, usize)] = &[
            ("AES-128-GCM", Family::Aes, 16),
            ("id-aes128-GCM", Family::Aes, 16),
            ("2.16.840.1.101.3.4.1.6", Family::Aes, 16),
            ("AES-192-GCM", Family::Aes, 24),
            ("id-aes192-GCM", Family::Aes, 24),
            ("2.16.840.1.101.3.4.1.26", Family::Aes, 24),
            ("AES-256-GCM", Family::Aes, 32),
            ("id-aes256-GCM", Family::Aes, 32),
            ("2.16.840.1.101.3.4.1.46", Family::Aes, 32),
            ("ARIA-128-GCM", Family::Aria, 16),
            ("1.2.410.200046.1.1.34", Family::Aria, 16),
            ("ARIA-192-GCM", Family::Aria, 24),
            ("1.2.410.200046.1.1.35", Family::Aria, 24),
            ("ARIA-256-GCM", Family::Aria, 32),
            ("1.2.410.200046.1.1.36", Family::Aria, 32),
        ];
        GCM.iter()
            .find(|(known, _, _)| known.as_bytes().eq_ignore_ascii_case(name))
            .map(|&(_, family, key_len)| Self { family, key_len })
    }

    /// CMAC under `key`, which must be the cipher's length.
    fn cmac(self, key: &[u8]) -> Option<Box<dyn Running>> {
        match self.family {
            Family::DesEde3 => Some(Box::new(Cmac64::new(DesEde3::new(key.try_into().ok()?)))),
            Family::DesEde => Some(Box::new(Cmac64::new(DesEde::new(key.try_into().ok()?)))),
            _ => Some(self.expand(key)?.cmac()),
        }
    }

    /// The expanded key, for a key of the cipher's length.
    fn expand(self, key: &[u8]) -> Option<Box<dyn Block>> {
        if key.len() != self.key_len {
            return None;
        }
        Some(match self.family {
            Family::Aes => Box::new(Aes::new(key).ok()?),
            Family::Aria => Box::new(Aria::new(key).ok()?),
            Family::Camellia => Box::new(Camellia::new(key).ok()?),
            _ => return None,
        })
    }
}

/// A 16-byte block cipher chosen at run time, which starts CMAC and GMAC.
trait Block {
    fn cmac(self: Box<Self>) -> Box<dyn Running>;
    fn gmac(self: Box<Self>, iv: Zeroizing<Vec<u8>>) -> Box<dyn Running>;
}

impl<C: BlockCipher + 'static> Block for C {
    fn cmac(self: Box<Self>) -> Box<dyn Running> {
        Box::new(Cmac::new(*self))
    }

    fn gmac(self: Box<Self>, iv: Zeroizing<Vec<u8>>) -> Box<dyn Running> {
        Box::new(Gmac {
            gcm: AesGcm::with_cipher(*self),
            iv,
            message: Zeroizing::new(Vec::new()),
        })
    }
}

/// Whether `given` holds properties that no algorithm of the default
/// provider has, under which the oracle fetches the MAC's digest or
/// cipher and finds none.
fn unmatched(given: &Given) -> bool {
    given
        .text("properties")
        .is_some_and(|query| !params::matches_default(query))
}

impl Setup {
    /// Checks `given` as the MAC sets it; `None` for any parameter the
    /// oracle's MAC refuses.
    fn new(kind: MacKind, given: &Given) -> Option<Self> {
        let key = given.octets("key").map(|key| Zeroizing::new(key.to_vec()));
        let size;
        let start = match kind {
            MacKind::Hash(Mac::Hmac) => {
                if unmatched(given) && given.has("digest") {
                    return None;
                }
                let digest = match given.text("digest") {
                    Some(name) => {
                        let algorithm = std::str::from_utf8(name)
                            .ok()
                            .and_then(Algorithm::from_name)
                            .filter(|algorithm| !algorithm.is_xof())?;
                        Some(algorithm)
                    }
                    None => None,
                };
                size = digest.map_or(0, |algorithm| algorithm.output_len() as i128);
                match (key, digest) {
                    (Some(key), Some(digest)) => Some(Start::Hmac(digest, key)),
                    (Some(_), None) => return None,
                    (None, _) => None,
                }
            }
            MacKind::Cmac | MacKind::Gmac => {
                if unmatched(given) && given.has("cipher") {
                    return None;
                }
                let cipher = match given.text("cipher") {
                    Some(name) if kind == MacKind::Cmac => Some(Cipher::cbc(name)?),
                    Some(name) => Some(Cipher::gcm(name)?),
                    None => None,
                };
                size = 16;
                let iv = given.octets("iv").map(|iv| Zeroizing::new(iv.to_vec()));
                if iv
                    .as_ref()
                    .is_some_and(|iv| iv.is_empty() || cipher.is_none())
                {
                    return None;
                }
                match (key, cipher) {
                    (Some(key), Some(cipher)) => {
                        if key.len() != cipher.key_len {
                            return None;
                        }
                        Some(if kind == MacKind::Cmac {
                            Start::Cmac(cipher, key)
                        } else {
                            Start::Gmac(cipher, key, iv)
                        })
                    }
                    (Some(_), None) => return None,
                    (None, _) => None,
                }
            }
            MacKind::Hash(mac @ (Mac::Kmac128 | Mac::Kmac256)) => {
                let custom = given.octets("custom").unwrap_or_default().to_vec();
                if custom.len() > oxi_ssl::hash::kmac::MAX_CUSTOM_LEN {
                    return None;
                }
                let default = if mac == Mac::Kmac128 {
                    Kmac128::DEFAULT_OUTPUT_LEN
                } else {
                    Kmac256::DEFAULT_OUTPUT_LEN
                };
                size = given.number("size").unwrap_or(default as i128);
                let xof = given.number("xof").is_some_and(|xof| xof != 0);
                match key {
                    Some(key) => {
                        let range =
                            oxi_ssl::hash::kmac::MIN_KEY_LEN..=oxi_ssl::hash::kmac::MAX_KEY_LEN;
                        if !range.contains(&key.len()) {
                            return None;
                        }
                        Some(Start::Kmac(mac, key, custom, xof))
                    }
                    None => None,
                }
            }
            MacKind::Poly1305 => {
                size = 16;
                match key {
                    Some(key) if key.len() == 32 => Some(Start::Poly1305(key)),
                    Some(_) => return None,
                    None => None,
                }
            }
            MacKind::Hash(Mac::SipHash) => {
                size = match given.number("size") {
                    None | Some(0) | Some(16) => 16,
                    Some(8) => 8,
                    Some(_) => return None,
                };
                let rounds = |name| u32::try_from(given.number(name).unwrap_or(0)).ok();
                let (c, d) = (rounds("c-rounds")?, rounds("d-rounds")?);
                match key {
                    Some(key) if key.len() == SipHash::KEY_LEN => Some(Start::SipHash(key, c, d)),
                    Some(_) => return None,
                    None => None,
                }
            }
            MacKind::Hash(mac) => {
                let (max_key, max_out, max_salt) = if mac == Mac::Blake2bMac {
                    (
                        Blake2bMac::MAX_KEY_LEN,
                        Blake2bMac::MAX_OUTPUT_LEN,
                        Blake2bMac::MAX_SALT_LEN,
                    )
                } else {
                    (
                        Blake2sMac::MAX_KEY_LEN,
                        Blake2sMac::MAX_OUTPUT_LEN,
                        Blake2sMac::MAX_SALT_LEN,
                    )
                };
                size = given.number("size").unwrap_or(max_out as i128);
                if !(1..=max_out as i128).contains(&size) {
                    return None;
                }
                let salt = given.octets("salt").unwrap_or_default().to_vec();
                let custom = given.octets("custom").unwrap_or_default().to_vec();
                if salt.len() > max_salt || custom.len() > max_salt {
                    return None;
                }
                match key {
                    Some(key) if (1..=max_key).contains(&key.len()) => {
                        Some(Start::Blake2(mac, key, salt, custom))
                    }
                    Some(_) => return None,
                    None => None,
                }
            }
        };
        Some(Self {
            start,
            size,
            no_key: match kind {
                MacKind::Gmac | MacKind::Poly1305 => Stage::Update,
                MacKind::Hash(Mac::SipHash) => Stage::Final,
                _ => Stage::Init,
            },
            tls_data: given.has("tls-data-size"),
        })
    }

    /// Starts the MAC; `None` without a key, where the oracle's
    /// `EVP_MAC_Init` fails.
    fn start(&self) -> Option<Box<dyn Running>> {
        let size = usize::try_from(self.size).ok()?;
        Some(match self.start.as_ref()? {
            Start::Hmac(algorithm, key) => hmac(*algorithm, key)?,
            Start::Cmac(cipher, key) => cipher.cmac(key)?,
            Start::Gmac(cipher, key, iv) => {
                let iv = match iv {
                    Some(iv) => iv.clone(),
                    None => {
                        let mut iv = Zeroizing::new(vec![0u8; 12]);
                        SystemRng.fill_bytes(&mut iv).ok()?;
                        iv
                    }
                };
                cipher.expand(key)?.gmac(iv)
            }
            Start::Kmac(Mac::Kmac128, key, custom, xof) => Box::new(Kmac {
                mac: Kmac128::new(key, custom).ok()?,
                size,
                xof: *xof,
            }),
            Start::Kmac(_, key, custom, xof) => Box::new(Kmac {
                mac: Kmac256::new(key, custom).ok()?,
                size,
                xof: *xof,
            }),
            Start::Poly1305(key) => {
                let key: &[u8; 32] = key.as_slice().try_into().ok()?;
                Box::new(Some(Poly1305::new(key)))
            }
            Start::SipHash(key, c, d) => Box::new(SipHash::new(key, size, *c, *d).ok()?),
            Start::Blake2(Mac::Blake2bMac, key, salt, custom) => {
                Box::new(Blake2bMac::new(key, size, salt, custom).ok()?)
            }
            Start::Blake2(_, key, salt, custom) => {
                Box::new(Blake2sMac::new(key, size, salt, custom).ok()?)
            }
        })
    }
}

/// CMAC over the CBC cipher `cipher` names under `key`, as `dgst -mac`
/// runs it; `None` for a cipher CMAC cannot run over or a key not of its
/// length.
pub(super) fn cmac(cipher: &[u8], key: &[u8]) -> Option<Box<dyn Running>> {
    let cipher = Cipher::cbc(cipher)?;
    if key.len() != cipher.key_len {
        return None;
    }
    cipher.cmac(key)
}

/// SipHash-2-4 with its 16-byte tag, as `dgst -mac` runs it; `None` for a
/// key that is not 16 bytes.
pub(super) fn siphash(key: &[u8]) -> Option<Box<dyn Running>> {
    Some(Box::new(SipHash::new(key, 16, 0, 0).ok()?))
}

/// Poly1305, as `dgst -mac` runs it; `None` for a key that is not 32
/// bytes.
pub(super) fn poly1305(key: &[u8]) -> Option<Box<dyn Running>> {
    let key: &[u8; 32] = key.try_into().ok()?;
    Some(Box::new(Some(Poly1305::new(key))))
}

/// A MAC under way.
pub(super) trait Running {
    fn update(&mut self, data: &[u8]);
    /// The tag of everything absorbed.
    fn finish(&mut self) -> Zeroizing<Vec<u8>>;
}

/// HMAC over `algorithm`, keyed; `None` for a digest HMAC cannot run.
fn hmac(algorithm: Algorithm, key: &[u8]) -> Option<Box<dyn Running>> {
    fn new<D: Digest + 'static>(key: &[u8]) -> Box<dyn Running> {
        let mut mac = Box::new(Hmac::<D>::default());
        mac.set_key(key);
        mac
    }
    let start = match algorithm {
        Algorithm::Sha1 => new::<Sha1>,
        Algorithm::Sha224 => new::<Sha224>,
        Algorithm::Sha256 => new::<Sha256>,
        Algorithm::Sha384 => new::<Sha384>,
        Algorithm::Sha512 => new::<Sha512>,
        Algorithm::Sha512_224 => new::<Sha512_224>,
        Algorithm::Sha512_256 => new::<Sha512_256>,
        Algorithm::Sha3_224 => new::<Sha3_224>,
        Algorithm::Sha3_256 => new::<Sha3_256>,
        Algorithm::Sha3_384 => new::<Sha3_384>,
        Algorithm::Sha3_512 => new::<Sha3_512>,
        Algorithm::Md5 => new::<Md5>,
        Algorithm::Md5Sha1 => new::<Md5Sha1>,
        Algorithm::Ripemd160 => new::<Ripemd160>,
        Algorithm::Sha256_192 => new::<Sha256_192>,
        Algorithm::Blake2b512 => new::<Blake2b512>,
        Algorithm::Blake2s256 => new::<Blake2s256>,
        Algorithm::Keccak224 => new::<Keccak224>,
        Algorithm::Keccak256 => new::<Keccak256>,
        Algorithm::Keccak384 => new::<Keccak384>,
        Algorithm::Keccak512 => new::<Keccak512>,
        _ => return None,
    };
    Some(start(key))
}

impl<D: Digest> Running for Hmac<D> {
    fn update(&mut self, data: &[u8]) {
        Hmac::update(self, data);
    }

    fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        let mut tag = D::ZEROED_OUTPUT;
        self.finalize_into(&mut tag);
        Zeroizing::new(tag.as_ref().to_vec())
    }
}

impl<C: BlockCipher> Running for Cmac<C> {
    fn update(&mut self, data: &[u8]) {
        Cmac::update(self, data);
    }

    fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        let mut tag = [0u8; 16];
        self.finalize_into(&mut tag);
        Zeroizing::new(tag.to_vec())
    }
}

impl<C: BlockCipher<8>> Running for Cmac64<C> {
    fn update(&mut self, data: &[u8]) {
        Cmac64::update(self, data);
    }

    fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        let mut tag = [0u8; 8];
        self.finalize_into(&mut tag);
        Zeroizing::new(tag.to_vec())
    }
}

/// GMAC: GCM over an empty plaintext with the message as its associated
/// data (SP 800-38D §2). GCM takes its associated data in one piece, so
/// the message is kept until the end.
struct Gmac<C> {
    gcm: AesGcm<C>,
    iv: Zeroizing<Vec<u8>>,
    message: Zeroizing<Vec<u8>>,
}

impl<C: BlockCipher> Running for Gmac<C> {
    fn update(&mut self, data: &[u8]) {
        self.message.extend_from_slice(data);
    }

    fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        let tag = self
            .gcm
            .encrypt_in_place_detached(&self.iv, &self.message, &mut [])
            .map(|tag| tag.as_bytes().to_vec())
            .unwrap_or_default();
        Zeroizing::new(tag)
    }
}

/// KMAC128 or KMAC256 with its output length, and whether it is
/// KMACXOF.
struct Kmac<M> {
    mac: M,
    size: usize,
    xof: bool,
}

macro_rules! kmac_running {
    ($($kmac:ty),*) => {$(
        impl Running for Kmac<$kmac> {
            fn update(&mut self, data: &[u8]) {
                self.mac.update(data);
            }

            fn finish(&mut self) -> Zeroizing<Vec<u8>> {
                let mut tag = Zeroizing::new(vec![0u8; self.size]);
                if self.xof {
                    self.mac.finalize_xof_into(&mut tag);
                } else {
                    self.mac.finalize_into(&mut tag);
                }
                tag
            }
        }
    )*};
}

kmac_running!(Kmac128, Kmac256);

/// Poly1305 finishes by value, so it is held until then.
impl Running for Option<Poly1305> {
    fn update(&mut self, data: &[u8]) {
        if let Some(mac) = self {
            mac.update(data);
        }
    }

    fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            self.take()
                .map(Poly1305::finalize)
                .unwrap_or_default()
                .to_vec(),
        )
    }
}

macro_rules! sized_running {
    ($($mac:ty),*) => {$(
        impl Running for $mac {
            fn update(&mut self, data: &[u8]) {
                <$mac>::update(self, data);
            }

            fn finish(&mut self) -> Zeroizing<Vec<u8>> {
                let mut tag = Zeroizing::new(vec![0u8; self.output_len()]);
                if self.finalize_into(&mut tag).is_err() {
                    tag.clear();
                }
                tag
            }
        }
    )*};
}

sized_running!(SipHash, Blake2bMac, Blake2sMac);

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    const KEY: &str = "hexkey:000102030405060708090a0b0c0d0e0f";

    /// The stitched AES-CBC-HMAC names run CMAC as the AES-CBC cipher of
    /// their key length (ADR 0013), in any case; names that are not
    /// stitched ciphers, and a key of the other length, are refused.
    #[test]
    fn stitched_names_run_cmac_as_aes_cbc() {
        let long = "hexkey:000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f";
        let cmac = |cipher: &str, key: &str| {
            run(
                &["mac", "-cipher", cipher, "-macopt", key, "CMAC"],
                b"hello",
            )
        };
        for (stitched, aes, key) in [
            ("AES-128-CBC-HMAC-SHA1", "AES-128-CBC", KEY),
            ("aes-128-cbc-hmac-sha256", "AES-128-CBC", KEY),
            ("AES-256-CBC-HMAC-SHA1", "AES-256-CBC", long),
            ("AES-256-CBC-HMAC-SHA256", "AES-256-CBC", long),
        ] {
            let tag = cmac(aes, key);
            assert_eq!(tag.0, 0, "{aes}");
            assert_eq!(cmac(stitched, key), tag, "{stitched}");
        }
        for (refused, key) in [
            ("AES-192-CBC-HMAC-SHA1", KEY),
            ("AES-128-CBC-HMAC-SHA384", KEY),
            ("AES-256-CBC-HMAC-SHA1", KEY),
        ] {
            let (code, out, _) = cmac(refused, key);
            assert_eq!((code, out.as_str()), (1, ""), "{refused}");
        }
    }

    #[test]
    fn every_mac_runs_on_stdin() {
        let cases: &[(&[&str], &str)] = &[
            (
                &["-digest", "SHA256", "-macopt", "key:secret", "HMAC"],
                "88AAB3EDE8D3ADF94D26AB90D3BAFD4A2083070C3BCCE9C014EE04A443847C0B",
            ),
            (
                &["-cipher", "AES-128-CBC", "-macopt", KEY, "CMAC"],
                "0B61A813CDA43396CD777F02DE83246B",
            ),
            (
                &[
                    "-cipher",
                    "AES-128-GCM",
                    "-macopt",
                    KEY,
                    "-macopt",
                    "hexiv:00",
                    "GMAC",
                ],
                "9043B799BB0DA214C3EC0A867E0D4A1B",
            ),
            (
                &[
                    "-macopt",
                    KEY,
                    "-macopt",
                    "size:16",
                    "-macopt",
                    "custom:Tag",
                    "KMAC-128",
                ],
                "A0FEE28E1F0DE5209742A68EF6E658D0",
            ),
            (
                &["-macopt", KEY, "-macopt", "size:8", "SIPHASH"],
                "81DF675798B34F00",
            ),
            (
                &[
                    "-macopt",
                    KEY,
                    "-macopt",
                    "size:16",
                    "-macopt",
                    "salt:s",
                    "-macopt",
                    "custom:c",
                    "BLAKE2SMAC",
                ],
                "5982867370A97EF72DD80BBD9455AA96",
            ),
        ];
        for (args, tag) in cases {
            let args: Vec<&str> = std::iter::once("mac").chain(args.iter().copied()).collect();
            assert_eq!(
                run(&args, b"hello"),
                (0, format!("{tag}\n"), String::new()),
                "{args:?}"
            );
        }
    }

    #[test]
    fn gmac_without_an_iv_draws_one() {
        let args = ["mac", "-cipher", "AES-128-GCM", "-macopt", KEY, "GMAC"];
        let (first, second) = (run(&args, b"hello"), run(&args, b"hello"));
        assert_eq!((first.0, first.1.len(), second.0), (0, 33, 0));
        assert_ne!(first.1, second.1);
    }

    #[test]
    fn errors_come_in_the_oracles_order() {
        let err = |args: &[&str]| {
            let args: Vec<&str> = std::iter::once("mac").chain(args.iter().copied()).collect();
            let (code, _, err) = run(&args, b"hello");
            (code, err)
        };
        assert_eq!(
            err(&["-macopt", "keyfile:", "BOGUS"]),
            (1, "Empty key file name\n".to_string())
        );
        assert_eq!(
            err(&["-in", "missing", "-macopt", "bogus:1", "HMAC"]),
            (1, "Parameter unknown 'bogus:1'\n".to_string())
        );
        assert_eq!(
            err(&[
                "-digest",
                "SHA256",
                "-macopt",
                "key:k",
                "-macopt",
                "tls-data-size:16",
                "HMAC"
            ]),
            (1, "EVP_MAC_update failed\n".to_string())
        );
        assert_eq!(
            err(&["-macopt", KEY, "-macopt", "size:8193", "KMAC128"]),
            (1, "output len is too large\n".to_string())
        );
        assert_eq!(
            err(&["-digest", "SHA256", "HMAC"]),
            (1, "EVP_MAC_Init failed\n".to_string())
        );
    }
}
