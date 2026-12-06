//! `kdf`: derive a key with a key derivation function (openssl-kdf(1)).
//!
//! As the oracle orders it: the KDF is looked up by name; every `-kdfopt`, then `-cipher`, `-digest` and `-mac`, is read as
//! one of the KDF's parameters ([`params`]); the parameters are set,
//! where a repeated name, an unknown digest, MAC or mode, or a value out of
//! the KDF's range fails as `KDF parameter error`; the output opens;
//! `-keylen` is required; and the key is derived, which fails as `EVP_KDF_derive failed` when an
//! input is missing or the derivation refuses its inputs. The key prints
//! as uppercase hex pairs joined by colons, then a blank line, or as bytes
//! with `-binary`.
//!
//! The derivations are oxi-ssl-hash's: HKDF and its fixed-digest forms,
//! TLS1-PRF, PBKDF2, scrypt, SSKDF, X963KDF, X942KDF-ASN1, KBKDF, SSHKDF,
//! and Argon2. Not here: TLS13-KDF, PKCS12KDF, IKEV2KDF, SNMPKDF, SRTPKDF,
//! KRB5KDF, HMAC-DRBG-KDF, KBKDF over CMAC, which the library lacks, and
//! the provider options other than `-provider default`, `-provider-path`
//! and `-provparam`.

use oxi_ssl::hash::argon2::{self, Variant, Version};
use oxi_ssl::hash::kbkdf::{self, Mode as KbMode};
use oxi_ssl::hash::sshkdf::{self, KeyType};
use oxi_ssl::hash::x942kdf::{self, KeyWrap, OtherInfo};
use oxi_ssl::hash::{Algorithm, Kdf, hkdf, pbkdf2, scrypt, sskdf, tls1_prf, x963kdf};
use zeroize::Zeroizing;

use super::params::{self, Given, Kind, Providers, Settable};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, create_output};
use crate::opts::{Entry, ParseError, Spec, Token, Value, integer};

const SPEC: Spec = Spec {
    command: "kdf",
    usage: "[options] kdf_name",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt(
            "kdfopt",
            Value::Str,
            "KDF algorithm control parameters in n:v form",
        ),
        Entry::opt("cipher", Value::Str, "Cipher"),
        Entry::opt("digest", Value::Str, "Digest"),
        Entry::opt("mac", Value::Str, "MAC"),
        Entry::Note("See 'Supported Controls' in the EVP_KDF_ docs"),
        Entry::Note(""),
        Entry::opt(
            "keylen",
            Value::Positive,
            "The size of the output derived key",
        ),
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
        Entry::Param("kdf_name", "Name of the KDF algorithm"),
    ],
};

/// A `kdf` command line, read before any work is done.
#[derive(Debug, Default)]
struct KdfRequest<'a> {
    name: &'a [u8],
    kdfopts: Vec<&'a [u8]>,
    cipher: Option<&'a [u8]>,
    digest: Option<&'a [u8]>,
    mac: Option<&'a [u8]>,
    keylen: Option<usize>,
    out: Option<&'a [u8]>,
    binary: bool,
    providers: Providers,
}

/// A KDF `kdf` runs, by the names the oracle lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KdfKind {
    Hkdf,
    /// HKDF with its digest fixed: HKDF-SHA256, HKDF-SHA384, HKDF-SHA512.
    HkdfWith(Algorithm),
    Lib(Kdf),
}

impl KdfKind {
    fn find(name: &[u8]) -> Option<Self> {
        let name = std::str::from_utf8(name).ok()?;
        const FIXED: &[(&str, Algorithm)] = &[
            ("HKDF-SHA256", Algorithm::Sha256),
            ("id-alg-hkdf-with-sha256", Algorithm::Sha256),
            ("1.2.840.113549.1.9.16.3.28", Algorithm::Sha256),
            ("HKDF-SHA384", Algorithm::Sha384),
            ("id-alg-hkdf-with-sha384", Algorithm::Sha384),
            ("1.2.840.113549.1.9.16.3.29", Algorithm::Sha384),
            ("HKDF-SHA512", Algorithm::Sha512),
            ("id-alg-hkdf-with-sha512", Algorithm::Sha512),
            ("1.2.840.113549.1.9.16.3.30", Algorithm::Sha512),
        ];
        if let Some(&(_, algorithm)) = FIXED
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            return Some(Self::HkdfWith(algorithm));
        }
        match Kdf::from_name(name)? {
            Kdf::Hkdf => Some(Self::Hkdf),
            kdf => Some(Self::Lib(kdf)),
        }
    }

    /// The parameters the KDF takes, as the oracle's `-kdfopt` finds them.
    fn settable(self) -> &'static [Settable] {
        const O: Kind = Kind::Octets;
        const T: Kind = Kind::Text;
        const SIZE: Kind = Kind::Unsigned(64);
        const INT: Kind = Kind::Signed(32);
        const U32: Kind = Kind::Unsigned(32);
        match self {
            Self::Hkdf => &[
                ("properties", T),
                ("digest", T),
                ("key", O),
                ("salt", O),
                ("info", O),
                ("mode", T),
            ],
            Self::HkdfWith(_) => &[("key", O), ("salt", O), ("info", O), ("mode", T)],
            Self::Lib(Kdf::Tls1Prf) => {
                &[("properties", T), ("digest", T), ("secret", O), ("seed", O)]
            }
            Self::Lib(Kdf::Pbkdf2) => &[
                ("properties", T),
                ("digest", T),
                ("salt", O),
                ("pass", O),
                ("iter", SIZE),
                ("pkcs5", INT),
            ],
            Self::Lib(Kdf::Sskdf) => &[
                ("properties", T),
                ("digest", T),
                ("key", O),
                ("salt", O),
                ("info", O),
                ("secret", O),
                ("mac", T),
                ("maclen", SIZE),
            ],
            Self::Lib(Kdf::Sshkdf) => &[
                ("properties", T),
                ("digest", T),
                ("key", O),
                ("xcghash", O),
                ("session_id", O),
                ("type", T),
            ],
            Self::Lib(Kdf::X963Kdf) => &[
                ("properties", T),
                ("digest", T),
                ("key", O),
                ("info", O),
                ("secret", O),
            ],
            Self::Lib(Kdf::Kbkdf) => &[
                ("properties", T),
                ("digest", T),
                ("key", O),
                ("salt", O),
                ("info", O),
                ("mode", T),
                ("r", INT),
                ("seed", O),
                ("mac", T),
                ("cipher", T),
                ("use-l", INT),
                ("use-separator", INT),
            ],
            Self::Lib(Kdf::X942KdfAsn1) => &[
                ("properties", T),
                ("digest", T),
                ("key", O),
                ("secret", O),
                ("acvp-info", O),
                ("partyu-info", O),
                ("ukm", O),
                ("partyv-info", O),
                ("supp-pubinfo", O),
                ("use-keybits", INT),
                ("supp-privinfo", O),
                ("cekalg", T),
            ],
            Self::Lib(Kdf::Scrypt) => &[
                ("properties", T),
                ("salt", O),
                ("pass", O),
                ("n", Kind::Unsigned(64)),
                ("r", U32),
                ("p", U32),
                ("maxmem_bytes", Kind::Unsigned(64)),
            ],
            Self::Lib(_) => &[
                ("properties", T),
                ("salt", O),
                ("pass", O),
                ("iter", U32),
                ("secret", O),
                ("size", U32),
                ("threads", U32),
                ("ad", O),
                ("lanes", U32),
                ("memcost", U32),
                ("version", U32),
                ("early_clean", U32),
            ],
        }
    }

    /// The second names the KDF takes for a parameter: `secret` for `key`,
    /// and in X9.42 `ukm` for `partyu-info`. A name and its alias count as
    /// one, so giving both repeats it.
    fn canonical(self, name: &'static str) -> &'static str {
        match (self, name) {
            (Self::Lib(Kdf::Sskdf | Kdf::X963Kdf | Kdf::X942KdfAsn1), "secret") => "key",
            (Self::Lib(Kdf::X942KdfAsn1), "ukm") => "partyu-info",
            _ => name,
        }
    }

    /// The parameters whose values add up when repeated, as the oracle's
    /// HKDF joins its `info` and TLS1-PRF its `seed`.
    fn joined(self) -> &'static [&'static str] {
        match self {
            Self::Hkdf | Self::HkdfWith(_) => &["info"],
            Self::Lib(Kdf::Tls1Prf) => &["seed"],
            _ => &[],
        }
    }
}

/// Runs `kdf`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| derive(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("kdf", &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<KdfRequest<'a>, u8> {
    let mut request = KdfRequest::default();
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
            "kdfopt" => request.kdfopts.push(value),
            "cipher" => request.cipher = Some(value),
            "digest" => request.digest = Some(value),
            "mac" => request.mac = Some(value),
            "keylen" => {
                // The table checked that it is a positive 32-bit number.
                let keylen = integer(value).map_err(|error| fail(&error, io))?;
                request.keylen = usize::try_from(keylen).ok();
            }
            "out" => request.out = Some(value),
            "binary" => request.binary = true,
            "provider" => request.providers.load("kdf", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "kdf: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    let mut params = parser.params().into_iter();
    match (params.next(), params.next()) {
        (Some(name), None) => request.name = name,
        _ => return Err(fail(&ParseError::Incomplete, io)),
    }
    Ok(request)
}

fn derive(request: &KdfRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let Some(kind) = KdfKind::find(request.name).filter(|_| request.providers.fetch()) else {
        say!(io.stderr, "Invalid KDF name ", request.name);
        say!(io.stderr, "kdf: Use -help for summary.");
        return Err(1);
    };
    let options: Vec<Zeroizing<Vec<u8>>> = request
        .kdfopts
        .iter()
        .map(|option| Zeroizing::new(option.to_vec()))
        .collect();
    let texts = super::mac::texts(
        &options,
        &[
            ("cipher", request.cipher),
            ("digest", request.digest),
            ("mac", request.mac),
        ],
    );
    let mut given = Vec::with_capacity(texts.len());
    for text in &texts {
        match params::from_text(text, kind.settable()) {
            Ok(mut param) => {
                param.name = kind.canonical(param.name);
                given.push(param);
            }
            Err(error) => {
                say!(io.stderr, error.line(text));
                return Err(1);
            }
        }
    }
    let Some(setup) =
        Given::joining(given, kind.joined()).and_then(|given| Setup::new(kind, given))
    else {
        say!(io.stderr, "KDF parameter error");
        return Err(1);
    };
    let mut out = create_output(request.out, Access::Private, None, io).map_err(|_| 1u8)?;
    let Some(keylen) = request.keylen else {
        say!(io.stderr, "Derived key length is mandatory!");
        return Err(1);
    };
    let mut key = Zeroizing::new(vec![0u8; keylen]);
    if setup.derive(&mut key).is_none() {
        say!(io.stderr, "EVP_KDF_derive failed");
        return Err(1);
    }
    let text = if request.binary {
        key
    } else {
        let mut text = Zeroizing::new(Vec::with_capacity(keylen * 3 + 1));
        for (at, &byte) in key.iter().enumerate() {
            if at > 0 {
                text.push(b':');
            }
            text.extend(super::hex_pair(byte).map(|digit| digit.to_ascii_uppercase()));
        }
        text.extend_from_slice(b"\n\n");
        text
    };
    match out.write_all(&text, io.stdout) {
        Ok(()) => Ok(0),
        Err(error) => Ok(out.failed("kdf", &error, io.stderr)),
    }
}

/// The digest a parameter names, as the KDFs take one: any fixed-length
/// digest. `None` for an XOF or a name that is none.
fn digest_named(name: &[u8]) -> Option<Algorithm> {
    std::str::from_utf8(name)
        .ok()
        .and_then(Algorithm::from_name)
        .filter(|algorithm| !algorithm.is_xof())
}

/// A KDF with its parameters set and checked.
struct Setup {
    kind: KdfKind,
    given: Given,
    /// The digest, set or the KDF's default.
    digest: Option<Algorithm>,
}

/// The MACs SSKDF and KBKDF take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacChoice {
    Hmac,
    Kmac128,
    Kmac256,
    /// CMAC, which oxi-ssl-hash's KBKDF does not run.
    Cmac,
    /// A MAC the KDF does not take, which it refuses when deriving.
    Other,
}

fn mac_named(name: &[u8]) -> Option<MacChoice> {
    let name = std::str::from_utf8(name).ok()?;
    use oxi_ssl::hash::Mac;
    Some(match Mac::from_name(name) {
        Some(Mac::Hmac) => MacChoice::Hmac,
        Some(Mac::Kmac128) => MacChoice::Kmac128,
        Some(Mac::Kmac256) => MacChoice::Kmac256,
        Some(_) => MacChoice::Other,
        None if name.eq_ignore_ascii_case("CMAC") => MacChoice::Cmac,
        None if ["GMAC", "POLY1305"]
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name)) =>
        {
            MacChoice::Other
        }
        None => return None,
    })
}

impl Setup {
    /// Checks the parameters as the KDF sets them; `None` for any value
    /// the oracle's KDF refuses there.
    fn new(kind: KdfKind, given: Given) -> Option<Self> {
        let digest = match given.text("digest") {
            Some(name) => Some(digest_named(name)?),
            None => None,
        };
        if given.has("properties") && (given.has("digest") || given.has("mac")) {
            return None;
        }
        let digest = match kind {
            KdfKind::HkdfWith(algorithm) => Some(algorithm),
            KdfKind::Lib(Kdf::Pbkdf2) => digest.or(Some(Algorithm::Sha1)),
            _ => digest,
        };
        match kind {
            KdfKind::Hkdf | KdfKind::HkdfWith(_) => {
                if let Some(mode) = given.text("mode") {
                    hkdf_mode(mode)?;
                }
            }
            KdfKind::Lib(Kdf::Pbkdf2) => {
                // A pkcs5 of 0 or less turns on SP 800-132's lower bounds,
                // which the oracle checks on the salt and the count as it
                // sets them, and on the key length as it derives.
                let checked = given.number("pkcs5").is_some_and(|pkcs5| pkcs5 <= 0);
                let iter = given.number("iter");
                if iter == Some(0)
                    || (checked && iter.is_some_and(|iter| iter < 1000))
                    || (checked && given.octets("salt").is_some_and(|salt| salt.len() < 16))
                {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::Scrypt) => {
                if let Some(n) = given.number("n")
                    && (n < 2 || n.count_ones() != 1)
                {
                    return None;
                }
                if given.number("r") == Some(0)
                    || given.number("p") == Some(0)
                    || given.number("maxmem_bytes") == Some(0)
                {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::Sskdf) => {
                if let Some(mac) = given.text("mac") {
                    mac_named(mac)?;
                }
                if given.number("maclen") == Some(0) {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::Sshkdf) => {
                if let Some(letter) = given.text("type") {
                    std::str::from_utf8(letter)
                        .ok()
                        .and_then(KeyType::from_letter)?;
                }
            }
            KdfKind::Lib(Kdf::Kbkdf) => {
                if let Some(mode) = given.text("mode") {
                    kbkdf_mode(mode)?;
                }
                let mac = match given.text("mac") {
                    Some(name) => Some(mac_named(name).filter(|mac| *mac != MacChoice::Other)?),
                    None => None,
                };
                // The oracle keys its MAC as soon as it has both, so an
                // HMAC with no digest or a KMAC key out of range fails here.
                if let (Some(mac), Some(key)) = (mac, given.octets("key")) {
                    let keyed = match mac {
                        MacChoice::Hmac => digest.is_some(),
                        MacChoice::Kmac128 | MacChoice::Kmac256 => {
                            (oxi_ssl::hash::kmac::MIN_KEY_LEN..=oxi_ssl::hash::kmac::MAX_KEY_LEN)
                                .contains(&key.len())
                        }
                        _ => true,
                    };
                    if !keyed {
                        return None;
                    }
                }
                if let Some(r) = given.number("r")
                    && !matches!(r, 8 | 16 | 24 | 32)
                {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::X942KdfAsn1) => {
                if let Some(name) = given.text("cekalg") {
                    std::str::from_utf8(name)
                        .ok()
                        .and_then(KeyWrap::from_name)?;
                }
            }
            KdfKind::Lib(Kdf::Argon2i | Kdf::Argon2d | Kdf::Argon2id) => {
                if let Some(version) = given.number("version") {
                    Version::from_number(u32::try_from(version).ok()?)?;
                }
                if given.number("iter") == Some(0)
                    || given.number("lanes") == Some(0)
                    || given.number("threads") == Some(0)
                    || given.number("memcost").is_some_and(|memory| memory < 8)
                    || given.number("size").is_some_and(|size| size < 4)
                    || given.octets("salt").is_some_and(|salt| salt.len() < 8)
                {
                    return None;
                }
            }
            KdfKind::Lib(_) => {}
        }
        Some(Self {
            kind,
            given,
            digest,
        })
    }

    /// Derives into `out`; `None` when an input is missing or the
    /// derivation refuses its inputs.
    fn derive(&self, out: &mut [u8]) -> Option<()> {
        let given = &self.given;
        let octets = |name| given.octets(name);
        match self.kind {
            KdfKind::Hkdf | KdfKind::HkdfWith(_) => {
                let digest = self.digest?;
                let key = octets("key")?;
                let salt = octets("salt").unwrap_or_default();
                let info = octets("info").unwrap_or_default();
                match given.text("mode").map_or(Some(HkdfMode::Both), hkdf_mode)? {
                    HkdfMode::Both => hkdf::derive_dyn(digest, salt, key, info, out).ok(),
                    HkdfMode::Extract => {
                        (out.len() == digest.output_len()).then_some(())?;
                        hkdf::extract_dyn(digest, salt, key, out).ok()
                    }
                    HkdfMode::Expand => hkdf::expand_dyn(digest, key, info, out).ok(),
                }
            }
            KdfKind::Lib(Kdf::Tls1Prf) => {
                let digest = self.digest?;
                let (secret, seed) = (octets("secret")?, octets("seed")?);
                tls1_prf::derive_dyn(digest, secret, seed, out).ok()
            }
            KdfKind::Lib(Kdf::Pbkdf2) => {
                let digest = self.digest?;
                let (pass, salt) = (octets("pass")?, octets("salt")?);
                let iterations = u32::try_from(given.number("iter").unwrap_or(2048)).ok()?;
                if given.number("pkcs5").is_some_and(|pkcs5| pkcs5 <= 0) && out.len() < 14 {
                    return None;
                }
                pbkdf2::derive_dyn(digest, pass, salt, iterations, out).ok()
            }
            KdfKind::Lib(Kdf::Scrypt) => {
                let (pass, salt) = (octets("pass")?, octets("salt")?);
                let defaults = scrypt::Params::default();
                let number = |name, default: u64| {
                    given
                        .number(name)
                        .map_or(Some(default), |n| u64::try_from(n).ok())
                };
                let params = scrypt::Params {
                    n: number("n", defaults.n)?,
                    r: u32::try_from(number("r", u64::from(defaults.r))?).ok()?,
                    p: u32::try_from(number("p", u64::from(defaults.p))?).ok()?,
                };
                let mut limits = scrypt::Limits::default();
                limits.max_memory = number("maxmem_bytes", limits.max_memory)?;
                scrypt::derive(pass, salt, &params, &limits, out).ok()
            }
            KdfKind::Lib(Kdf::Sskdf) => {
                let secret = octets("key").or_else(|| octets("secret"))?;
                let info = octets("info").unwrap_or_default();
                match given.text("mac").map(mac_named) {
                    None => sskdf::derive_hash_dyn(self.digest?, secret, info, out).ok(),
                    Some(Some(MacChoice::Hmac)) => {
                        let salt = octets("salt").unwrap_or_default();
                        sskdf::derive_hmac_dyn(self.digest?, secret, info, salt, out).ok()
                    }
                    Some(Some(mac @ (MacChoice::Kmac128 | MacChoice::Kmac256))) => {
                        let maclen = match given.number("maclen") {
                            Some(len) => Some(usize::try_from(len).ok()?),
                            None => None,
                        };
                        let salt = octets("salt");
                        if mac == MacChoice::Kmac128 {
                            sskdf::derive_kmac128(secret, info, salt, maclen, out).ok()
                        } else {
                            sskdf::derive_kmac256(secret, info, salt, maclen, out).ok()
                        }
                    }
                    Some(_) => None,
                }
            }
            KdfKind::Lib(Kdf::X963Kdf) => {
                let secret = octets("key").or_else(|| octets("secret"))?;
                let info = octets("info").unwrap_or_default();
                x963kdf::derive_dyn(self.digest?, secret, info, out).ok()
            }
            KdfKind::Lib(Kdf::Sshkdf) => {
                let key_type = std::str::from_utf8(given.text("type")?)
                    .ok()
                    .and_then(KeyType::from_letter)?;
                let (key, hash, session) =
                    (octets("key")?, octets("xcghash")?, octets("session_id")?);
                sshkdf::derive_dyn(self.digest?, key, hash, session, key_type, out).ok()
            }
            KdfKind::Lib(Kdf::Kbkdf) => {
                let key = octets("key")?;
                let label = octets("salt").unwrap_or_default();
                let context = octets("info").unwrap_or_default();
                let flag = |name, default: bool| given.number(name).map_or(default, |n| n != 0);
                let mode = given
                    .text("mode")
                    .map_or(Some(KbMode::Counter), kbkdf_mode)?;
                let iv = octets("seed").unwrap_or_default();
                if mode == KbMode::Counter && !iv.is_empty() {
                    return None;
                }
                match given.text("mac").map(mac_named) {
                    Some(Some(MacChoice::Hmac)) => {
                        let params = kbkdf::Params {
                            mode,
                            label,
                            context,
                            iv,
                            use_l: flag("use-l", true),
                            use_separator: flag("use-separator", true),
                            counter_bits: u32::try_from(given.number("r").unwrap_or(32)).ok()?,
                        };
                        kbkdf::derive_hmac_dyn(self.digest?, key, &params, out).ok()
                    }
                    Some(Some(MacChoice::Kmac128)) => {
                        kbkdf::derive_kmac128(key, label, context, out).ok()
                    }
                    Some(Some(MacChoice::Kmac256)) => {
                        kbkdf::derive_kmac256(key, label, context, out).ok()
                    }
                    _ => None,
                }
            }
            KdfKind::Lib(Kdf::X942KdfAsn1) => {
                let secret = octets("key").or_else(|| octets("secret"))?;
                let wrap = std::str::from_utf8(given.text("cekalg")?)
                    .ok()
                    .and_then(KeyWrap::from_name)?;
                let use_keybits = given.number("use-keybits").is_none_or(|n| n != 0);
                let other = OtherInfo {
                    party_u_info: octets("partyu-info")
                        .or_else(|| octets("ukm"))
                        .unwrap_or_default(),
                    party_v_info: octets("partyv-info").unwrap_or_default(),
                    supp_pub_info: match octets("supp-pubinfo") {
                        Some(info) => Some(info),
                        None if use_keybits => None,
                        None => Some(&[]),
                    },
                    supp_priv_info: octets("supp-privinfo").unwrap_or_default(),
                    acvp_info: octets("acvp-info").unwrap_or_default(),
                };
                x942kdf::derive_dyn(self.digest?, secret, wrap, &other, out).ok()
            }
            KdfKind::Lib(kdf @ (Kdf::Argon2i | Kdf::Argon2d | Kdf::Argon2id)) => {
                let variant = match kdf {
                    Kdf::Argon2i => Variant::Argon2i,
                    Kdf::Argon2d => Variant::Argon2d,
                    _ => Variant::Argon2id,
                };
                let mut params = argon2::Params::new(variant);
                let number = |name| match given.number(name) {
                    Some(n) => u32::try_from(n).ok().map(Some),
                    None => Some(None),
                };
                if let Some(passes) = number("iter")? {
                    params.passes = passes;
                }
                if let Some(lanes) = number("lanes")? {
                    params.lanes = lanes;
                }
                if let Some(memory) = number("memcost")? {
                    params.memory_kib = memory;
                }
                if let Some(version) = number("version")? {
                    params.version = Version::from_number(version)?;
                }
                // The oracle's `kdf` sets no thread pool, so more than one
                // thread fails.
                if number("threads")?.is_some_and(|threads| threads > 1) {
                    return None;
                }
                let pass = octets("pass").unwrap_or_default();
                let salt = octets("salt")?;
                let secret = octets("secret").unwrap_or_default();
                let ad = octets("ad").unwrap_or_default();
                argon2::derive(
                    pass,
                    salt,
                    secret,
                    ad,
                    &params,
                    &argon2::Limits::default(),
                    out,
                )
                .ok()
            }
            KdfKind::Lib(_) => None,
        }
    }
}

/// HKDF's modes (RFC 5869): both steps, or one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HkdfMode {
    Both,
    Extract,
    Expand,
}

fn hkdf_mode(name: &[u8]) -> Option<HkdfMode> {
    [
        ("EXTRACT_AND_EXPAND", HkdfMode::Both),
        ("EXTRACT_ONLY", HkdfMode::Extract),
        ("EXPAND_ONLY", HkdfMode::Expand),
    ]
    .into_iter()
    .find(|(known, _)| known.as_bytes().eq_ignore_ascii_case(name))
    .map(|(_, mode)| mode)
}

fn kbkdf_mode(name: &[u8]) -> Option<KbMode> {
    [("COUNTER", KbMode::Counter), ("FEEDBACK", KbMode::Feedback)]
        .into_iter()
        .find(|(known, _)| known.as_bytes().eq_ignore_ascii_case(name))
        .map(|(_, mode)| mode)
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    fn kdf(args: &[&str]) -> (u8, String, String) {
        let args: Vec<&str> = std::iter::once("kdf").chain(args.iter().copied()).collect();
        run(&args, b"")
    }

    #[test]
    fn hkdf_prints_colon_hex_and_a_blank_line() {
        assert_eq!(
            kdf(&[
                "-keylen",
                "2",
                "-kdfopt",
                "digest:SHA256",
                "-kdfopt",
                "key:k",
                "HKDF"
            ]),
            (0, "E4:99\n\n".to_string(), String::new())
        );
    }

    #[test]
    fn a_key_length_is_required_once_the_output_opens() {
        assert_eq!(
            kdf(&["-kdfopt", "digest:SHA256", "HKDF"]),
            (
                1,
                String::new(),
                "Derived key length is mandatory!\n".to_string()
            )
        );
        assert_eq!(
            kdf(&["-kdfopt", "bogus:1", "HKDF"]).2,
            "Parameter unknown 'bogus:1'\n"
        );
    }

    #[test]
    fn repeated_info_joins_and_other_names_refuse() {
        let base = [
            "-keylen",
            "16",
            "-kdfopt",
            "digest:SHA256",
            "-kdfopt",
            "key:k",
        ];
        let joined = kdf(&[
            &base[..],
            &["-kdfopt", "info:a", "-kdfopt", "info:b", "HKDF"],
        ]
        .concat());
        assert_eq!(
            joined.1,
            "16:D5:69:46:3D:E8:0C:A3:BB:A8:E5:26:36:A5:A0:BC\n\n"
        );
        let twice = kdf(&[&base[..], &["-digest", "SHA1", "HKDF"]].concat());
        assert_eq!((twice.0, twice.2.as_str()), (1, "KDF parameter error\n"));
    }
}
