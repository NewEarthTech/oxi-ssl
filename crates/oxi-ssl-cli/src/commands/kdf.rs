//! `kdf`: derive a key with a key derivation function (openssl-kdf(1)).
//!
//! As the oracle orders it: the KDF is looked up by name; every `-kdfopt`,
//! `-cipher`, `-digest` and `-mac` is read, in the order given, as one of
//! the KDF's parameters (`params`); the parameters are set, where a
//! repeated name, an unknown digest, MAC or mode, or a value out of the
//! KDF's range fails as `KDF parameter error`; the output opens; `-keylen`
//! is required; and the key is derived, which fails as `EVP_KDF_derive
//! failed` when an input is missing or the derivation refuses its inputs. The key prints
//! as uppercase hex pairs joined by colons, then a blank line, or as bytes
//! with `-binary`.
//!
//! The derivations are oxi-ssl-hash's: HKDF and its fixed-digest forms,
//! TLS13-KDF, TLS1-PRF, PBKDF2, scrypt, SSKDF, X963KDF, X942KDF-ASN1, KBKDF
//! over HMAC, CMAC and KMAC, SSHKDF, IKEV2KDF, SNMPKDF, SRTPKDF, KRB5KDF,
//! HMAC-DRBG-KDF, and Argon2; and oxi-ssl-pkcs's PKCS12KDF, the derivation
//! of PKCS #12 files. KRB5KDF and KBKDF's CMAC take the stitched
//! AES-CBC-HMAC names as their AES-CBC cipher, as the oracle does
//! (ADR 0013). Not here: KRB5KDF over a cipher mode other than CBC and
//! ECB, and the provider options other than `-provider default`,
//! `-provider-path` and `-provparam`.

use oxi_ssl::hash::argon2::{self, Variant, Version};
use oxi_ssl::hash::kbkdf::{self, Mode as KbMode};
use oxi_ssl::hash::sshkdf::{self, KeyType};
use oxi_ssl::hash::x942kdf::{self, KeyWrap, OtherInfo};
use oxi_ssl::hash::{
    Algorithm, Kdf, hkdf, hmac_drbg, ikev2kdf, krb5kdf, pbkdf2, scrypt, snmpkdf, srtpkdf, sskdf,
    tls1_prf, tls13_kdf, x963kdf,
};
use oxi_ssl::symm::{Aes, Aria, BlockCipher, Camellia, DesEde, DesEde3};
use zeroize::Zeroizing;

use super::enc::cipher::{Cipher, Family, Lookup, Mode};
use super::params::{self, Given, Kind, Providers, Settable};
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::keys::file::{Access, create_output};
use crate::opts::{Entry, ParseError, Spec, Token, Value, integer};

pub(super) const SPEC: Spec = Spec {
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
    options: params::Options<'a>,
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
    /// PKCS #12's derivation, which oxi-ssl-pkcs holds.
    Pkcs12,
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
        if name.eq_ignore_ascii_case("PKCS12KDF") {
            return Some(Self::Pkcs12);
        }
        match Kdf::from_name(name)? {
            Kdf::Hkdf => Some(Self::Hkdf),
            kdf => Some(Self::Lib(kdf)),
        }
    }

    /// The parameters the KDF takes, as the oracle's `-kdfopt` finds them,
    /// in the order 4.1.1's `list -verbose` prints them.
    fn settable(self) -> &'static [Settable] {
        const O: Kind = Kind::Octets;
        const T: Kind = Kind::Text;
        const SIZE: Kind = Kind::Unsigned(64);
        const INT: Kind = Kind::Signed(32);
        const U32: Kind = Kind::Unsigned(32);
        match self {
            Self::Hkdf => &[
                ("mode", T),
                ("key", O),
                ("salt", O),
                ("properties", T),
                ("digest", T),
                ("info", O),
            ],
            Self::HkdfWith(_) => &[("mode", T), ("key", O), ("salt", O), ("info", O)],
            Self::Lib(Kdf::Tls1Prf) => {
                &[("properties", T), ("digest", T), ("secret", O), ("seed", O)]
            }
            Self::Lib(Kdf::Pbkdf2) => &[
                ("properties", T),
                ("digest", T),
                ("pass", O),
                ("salt", O),
                ("iter", SIZE),
                ("pkcs5", INT),
            ],
            Self::Lib(Kdf::Sskdf) => &[
                ("secret", O),
                ("key", O),
                ("info", O),
                ("properties", T),
                ("digest", T),
                ("mac", T),
                ("salt", O),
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
                ("secret", O),
                ("key", O),
                ("info", O),
                ("properties", T),
                ("digest", T),
            ],
            Self::Lib(Kdf::Kbkdf) => &[
                ("info", O),
                ("salt", O),
                ("key", O),
                ("seed", O),
                ("digest", T),
                ("cipher", T),
                ("mac", T),
                ("mode", T),
                ("properties", T),
                ("use-l", INT),
                ("use-separator", INT),
                ("r", INT),
            ],
            Self::Lib(Kdf::X942KdfAsn1) => &[
                ("properties", T),
                ("digest", T),
                ("secret", O),
                ("key", O),
                ("ukm", O),
                ("acvp-info", O),
                ("partyu-info", O),
                ("partyv-info", O),
                ("supp-pubinfo", O),
                ("supp-privinfo", O),
                ("use-keybits", INT),
                ("cekalg", T),
            ],
            Self::Pkcs12 => &[
                ("properties", T),
                ("digest", T),
                ("pass", O),
                ("salt", O),
                ("iter", SIZE),
                ("id", INT),
            ],
            Self::Lib(Kdf::Tls13Kdf) => &[
                ("mode", T),
                ("key", O),
                ("salt", O),
                ("properties", T),
                ("digest", T),
                ("prefix", O),
                ("label", O),
                ("data", O),
            ],
            Self::Lib(Kdf::Ikev2Kdf) => &[
                ("properties", T),
                ("digest", T),
                ("ni", O),
                ("nr", O),
                ("spii", O),
                ("spir", O),
                ("seed", O),
                ("key", O),
                ("secret", O),
                ("mode", INT),
            ],
            Self::Lib(Kdf::SnmpKdf) => &[("properties", T), ("digest", T), ("eid", O), ("pass", O)],
            Self::Lib(Kdf::SrtpKdf) => &[
                ("properties", T),
                ("cipher", T),
                ("key", O),
                ("salt", O),
                ("index", O),
                ("kdr", U32),
                ("label", U32),
            ],
            Self::Lib(Kdf::Krb5Kdf) => &[
                ("properties", T),
                ("cipher", T),
                ("key", O),
                ("constant", O),
            ],
            Self::Lib(Kdf::HmacDrbgKdf) => &[
                ("properties", T),
                ("digest", T),
                ("entropy", O),
                ("nonce", O),
            ],
            Self::Lib(Kdf::Scrypt) => &[
                ("pass", O),
                ("salt", O),
                ("n", Kind::Unsigned(64)),
                ("r", U32),
                ("p", U32),
                ("maxmem_bytes", Kind::Unsigned(64)),
                ("properties", T),
            ],
            Self::Lib(_) => &[
                ("pass", O),
                ("salt", O),
                ("secret", O),
                ("ad", O),
                ("size", U32),
                ("iter", U32),
                ("threads", U32),
                ("lanes", U32),
                ("memcost", U32),
                ("early_clean", U32),
                ("version", U32),
                ("properties", T),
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

/// The parameters the KDF `name` takes, by any name the oracle lists for
/// it, as `list -verbose` shows them.
pub(super) fn settable(name: &[u8]) -> Option<&'static [Settable]> {
    KdfKind::find(name).map(KdfKind::settable)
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
            "kdfopt" => request.options.text(value),
            "cipher" => request.options.named("cipher", value),
            "digest" => request.options.named("digest", value),
            "mac" => request.options.named("mac", value),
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
    let texts = request
        .options
        .texts(false, &mut io.stdin)
        .map_err(|_| 1u8)?;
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
    /// CMAC, over the cipher `cipher` names.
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
            // PKCS12KDF and SNMPKDF take an XOF and fail as they derive.
            Some(name) if matches!(kind, KdfKind::Pkcs12 | KdfKind::Lib(Kdf::SnmpKdf)) => Some(
                std::str::from_utf8(name)
                    .ok()
                    .and_then(Algorithm::from_name)?,
            ),
            Some(name) => Some(digest_named(name)?),
            None => None,
        };
        // The oracle fetches the digest, MAC or cipher under the
        // properties, which find it only in the default provider.
        if given
            .text("properties")
            .is_some_and(|query| !params::matches_default(query))
            && (given.has("digest") || given.has("mac") || given.has("cipher"))
        {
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
                // CMAC takes its cipher as it is set: a CBC cipher.
                let cmac_cipher = match (mac, given.text("cipher")) {
                    (Some(MacChoice::Cmac), Some(name)) => Some(cmac_cipher(name)?),
                    _ => None,
                };
                // The oracle keys its MAC as soon as it has both, so an
                // HMAC with no digest, a KMAC key out of range, or a CMAC
                // with no cipher or a key of the wrong length fails here.
                // An empty key counts as none, and fails as it derives.
                let key = given.octets("key").filter(|key| !key.is_empty());
                if let (Some(mac), Some(key)) = (mac, key) {
                    let keyed = match mac {
                        MacChoice::Hmac => digest.is_some(),
                        MacChoice::Kmac128 | MacChoice::Kmac256 => {
                            (oxi_ssl::hash::kmac::MIN_KEY_LEN..=oxi_ssl::hash::kmac::MAX_KEY_LEN)
                                .contains(&key.len())
                        }
                        MacChoice::Cmac => cmac_cipher.is_some_and(|c| c.key_len == key.len()),
                        MacChoice::Other => true,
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
            KdfKind::Lib(Kdf::Tls13Kdf) if !given.is_empty() => {
                // TLS13-KDF takes one step: HKDF's both-steps mode, the
                // default, fails when any parameter is set, and when none
                // is, as it derives.
                let mode = given.text("mode").and_then(hkdf_mode)?;
                if mode == HkdfMode::Both {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::Ikev2Kdf) => {
                if digest.is_some_and(|digest| !IKEV2_DIGESTS.contains(&digest))
                    || given
                        .number("mode")
                        .is_some_and(|mode| !(0..=2).contains(&mode))
                    || ["ni", "nr"].iter().any(|name| {
                        given
                            .octets(name)
                            .is_some_and(|nonce| !(8..=256).contains(&nonce.len()))
                    })
                {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::SnmpKdf) => {
                if given
                    .octets("pass")
                    .is_some_and(|pass| pass.len() < snmpkdf::MIN_PASSWORD_LEN)
                {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::SrtpKdf) => {
                let cipher = match given.text("cipher") {
                    Some(name) => Some(srtp_cipher(name)?),
                    None => None,
                };
                if let (Some(cipher), Some(key)) = (cipher, given.octets("key"))
                    && key.len() != cipher.key_len
                {
                    return None;
                }
                let kdr_ok = |kdr: i128| kdr == 0 || (kdr <= 1 << 24 && kdr.count_ones() == 1);
                if given
                    .octets("salt")
                    .is_some_and(|salt| salt.len() < srtpkdf::SALT_LEN)
                    || given.number("kdr").is_some_and(|kdr| !kdr_ok(kdr))
                    || given.number("label").is_some_and(|label| label > 7)
                {
                    return None;
                }
            }
            KdfKind::Lib(Kdf::Krb5Kdf) => {
                if let Some(name) = given.text("cipher") {
                    known_cipher(name)?;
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
            KdfKind::Pkcs12 | KdfKind::Lib(_) => {}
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
                    // The pseudorandom key is the digest's length; the
                    // library refuses any other.
                    HkdfMode::Extract => hkdf::extract_dyn(digest, salt, key, out).ok(),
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
                // The oracle bounds the memory alone, 1025 MiB by default;
                // the work N r p is the caller's to choose, as there.
                let limits = scrypt::Limits {
                    max_memory: number("maxmem_bytes", scrypt::Limits::default().max_memory)?,
                    max_work: u64::MAX,
                };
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
                    Some(Some(MacChoice::Cmac)) => {
                        let params = kbkdf::Params {
                            mode,
                            label,
                            context,
                            iv,
                            use_l: flag("use-l", true),
                            use_separator: flag("use-separator", true),
                            counter_bits: u32::try_from(given.number("r").unwrap_or(32)).ok()?,
                        };
                        let cipher = cmac_cipher(given.text("cipher")?)?;
                        match keyed_cipher(cipher.family, key)? {
                            Keyed::Wide(cipher) => kbkdf::derive_cmac(&*cipher, &params, out),
                            Keyed::Narrow(cipher) => kbkdf::derive_cmac_64(&*cipher, &params, out),
                        }
                        .ok()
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
            KdfKind::Pkcs12 => {
                let (pass, salt) = (octets("pass")?, octets("salt")?);
                if pass.is_empty() && salt.is_empty() {
                    return None;
                }
                // Zero iterations count as one; the purpose byte is the
                // number's low byte.
                let iterations = u32::try_from(given.number("iter").unwrap_or(1).max(1)).ok()?;
                let id = (given.number("id").unwrap_or(0) & 0xff) as u8;
                oxi_ssl::pkcs::pkcs12::derive_key(self.digest?, id, pass, salt, iterations, out)
                    .ok()
            }
            KdfKind::Lib(Kdf::Tls13Kdf) => {
                let digest = self.digest?;
                let prefix = octets("prefix").unwrap_or_default();
                let label = octets("label").unwrap_or_default();
                match given.text("mode").and_then(hkdf_mode)? {
                    HkdfMode::Extract => {
                        let salt = octets("salt").unwrap_or_default();
                        tls13_kdf::extract_dyn(digest, salt, prefix, label, octets("key"), out).ok()
                    }
                    HkdfMode::Expand => {
                        let data = octets("data").unwrap_or_default();
                        tls13_kdf::expand_dyn(digest, octets("key")?, prefix, label, data, out).ok()
                    }
                    HkdfMode::Both => None,
                }
            }
            KdfKind::Lib(Kdf::Ikev2Kdf) => self.ikev2(out),
            KdfKind::Lib(Kdf::SnmpKdf) => {
                snmpkdf::derive_dyn(self.digest?, octets("pass")?, octets("eid")?, out).ok()
            }
            KdfKind::Lib(Kdf::SrtpKdf) => self.srtp(out),
            KdfKind::Lib(Kdf::Krb5Kdf) => self.krb5(out),
            KdfKind::Lib(Kdf::HmacDrbgKdf) => {
                let (entropy, nonce) = (octets("entropy")?, octets("nonce")?);
                hmac_drbg::derive_dyn(self.digest?, entropy, nonce, out).ok()
            }
            KdfKind::Lib(_) => None,
        }
    }

    /// IKEV2KDF: SKEYSEED (mode 0, the default) from the shared secret and
    /// nonces; the keying material (mode 1) of the IKE SA from SKEYSEED
    /// (`seed`) when an SPI is given, else of a child SA from `key`, SK_d,
    /// with a new shared secret or none; or the rekeyed SKEYSEED (mode 2)
    /// from SK_d and the new shared secret. As the oracle checks them, a
    /// shared secret is 28 to 1,024 bytes, SKEYSEED and SK_d a hash length
    /// when they key a single PRF, and keying material a hash length to
    /// 2,048 bytes; an empty value counts as none, but an SPI given empty
    /// still asks for the IKE SA.
    fn ikev2(&self, out: &mut [u8]) -> Option<()> {
        let given = &self.given;
        let present = |name| given.octets(name).filter(|value| !value.is_empty());
        let digest = self.digest?;
        let (ni, nr) = (given.octets("ni")?, given.octets("nr")?);
        let len = digest.output_len();
        let secret = || ikev2_secret(present("secret")?);
        match given.number("mode").unwrap_or(0) {
            0 => ikev2kdf::skeyseed_dyn(digest, &secret()?, ni, nr, out).ok(),
            1 => {
                if !(len..=2048).contains(&out.len()) {
                    return None;
                }
                if given.has("spii") || given.has("spir") {
                    let (spii, spir) = (present("spii")?, present("spir")?);
                    if present("secret").is_some() {
                        return None;
                    }
                    let seed = present("seed").filter(|seed| seed.len() == len)?;
                    ikev2kdf::prf_plus_dyn(digest, seed, &[ni, nr, spii, spir], out).ok()
                } else {
                    let key = present("key")?;
                    match present("secret") {
                        Some(_) => {
                            let secret = secret()?;
                            ikev2kdf::prf_plus_dyn(digest, key, &[&secret, ni, nr], out).ok()
                        }
                        None => ikev2kdf::prf_plus_dyn(digest, key, &[ni, nr], out).ok(),
                    }
                }
            }
            _ => {
                let key = present("key").filter(|key| key.len() == len)?;
                ikev2kdf::rekey_skeyseed_dyn(digest, key, &secret()?, ni, nr, out).ok()
            }
        }
    }

    /// SRTPKDF: the key the label names, its length by the label (the
    /// cipher's key for 0, 3 and 6, 20 bytes for 1 and 4, 14 for the
    /// salts), written at the start of the output with zeros after it. The
    /// oracle leaves the rest of its buffer unwritten, so its tail is
    /// whatever the allocation held: zeros when it is fresh. The index, cut to 6 bytes or to SRTCP's 4,
    /// divided by the key derivation rate, gives `r` when both are set.
    fn srtp(&self, out: &mut [u8]) -> Option<()> {
        let given = &self.given;
        let cipher = srtp_cipher(given.text("cipher")?)?;
        let key = given.octets("key")?;
        let salt: &[u8; srtpkdf::SALT_LEN] = given
            .octets("salt")?
            .get(..srtpkdf::SALT_LEN)?
            .try_into()
            .ok()?;
        let label = u8::try_from(given.number("label").unwrap_or(0)).ok()?;
        let len = match label {
            0 | 3 | 6 => cipher.key_len,
            1 | 4 => 20,
            _ => 14,
        };
        let r_len = if matches!(label, 3..=5) { 4 } else { 6 };
        let kdr = u64::try_from(given.number("kdr").unwrap_or(0)).ok()?;
        let index = given.octets("index").unwrap_or_default();
        let r = if kdr == 0 || index.is_empty() {
            0
        } else {
            let index = index.get(..r_len)?;
            index
                .iter()
                .fold(0u64, |acc, &byte| acc << 8 | u64::from(byte))
                >> kdr.trailing_zeros()
        };
        let (key_out, rest) = out.split_at_mut_checked(len)?;
        srtpkdf::derive(key, salt, label, &r.to_be_bytes()[8 - r_len..], key_out).ok()?;
        rest.fill(0);
        Some(())
    }

    /// KRB5KDF: DR over the cipher, CBC or ECB, as long as the cipher's
    /// key; with DES-EDE3-CBC, 21 bytes give DR and 24 its random-to-key.
    fn krb5(&self, out: &mut [u8]) -> Option<()> {
        let given = &self.given;
        let cipher = known_cipher(given.text("cipher")?)?;
        let (key, constant) = (given.octets("key")?, given.octets("constant")?);
        if key.len() != cipher.key_len || !matches!(cipher.mode, Mode::Cbc | Mode::Ecb) {
            return None;
        }
        let des3_cbc = cipher.family == Family::DesEde3 && cipher.mode == Mode::Cbc;
        match keyed_cipher(cipher.family, key)? {
            Keyed::Wide(cipher) if out.len() == key.len() => {
                krb5kdf::derive(&*cipher, constant, out).ok()
            }
            Keyed::Narrow(cipher) if des3_cbc && out.len() == 24 => {
                let mut random = Zeroizing::new([0u8; 21]);
                krb5kdf::derive_64(&*cipher, constant, &mut *random).ok()?;
                let out: &mut [u8; 24] = out.try_into().ok()?;
                krb5kdf::des3_random_to_key(&random, out);
                Some(())
            }
            Keyed::Narrow(cipher) if out.len() == key.len() || (des3_cbc && out.len() == 21) => {
                krb5kdf::derive_64(&*cipher, constant, out).ok()
            }
            _ => None,
        }
    }
}

/// The lengths the oracle's IKEV2KDF pads a shared secret to, with zeros
/// in front: those of the ECDH and MODP groups' secrets, from P-256's to
/// the 8192-bit group's.
const IKEV2_SECRET_LENGTHS: [usize; 9] = [32, 48, 66, 128, 256, 384, 512, 768, 1024];

/// A shared secret of 28 to 1,024 bytes, padded to the next of
/// [`IKEV2_SECRET_LENGTHS`] as the oracle pads it; `None` for any other.
fn ikev2_secret(secret: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if secret.len() < 28 {
        return None;
    }
    let len = *IKEV2_SECRET_LENGTHS
        .iter()
        .find(|&&len| len >= secret.len())?;
    let mut padded = Zeroizing::new(vec![0u8; len]);
    padded[len - secret.len()..].copy_from_slice(secret);
    Some(padded)
}

/// The hashes IKEV2KDF takes.
const IKEV2_DIGESTS: [Algorithm; 5] = [
    Algorithm::Sha1,
    Algorithm::Sha224,
    Algorithm::Sha256,
    Algorithm::Sha384,
    Algorithm::Sha512,
];

/// A cipher `enc` knows, by any of its names, or the AES-CBC cipher a
/// stitched name stands for (ADR 0013); `None` for any other, which the
/// oracle fails to fetch as the parameter is set.
fn known_cipher(name: &[u8]) -> Option<&'static Cipher> {
    match super::mac::unstitched(name) {
        Lookup::Cipher(cipher) => Some(cipher),
        _ => None,
    }
}

/// The AES-CTR cipher SRTPKDF takes.
fn srtp_cipher(name: &[u8]) -> Option<&'static Cipher> {
    known_cipher(name).filter(|cipher| cipher.family == Family::Aes && cipher.mode == Mode::Ctr)
}

/// The CBC cipher KBKDF's CMAC takes.
fn cmac_cipher(name: &[u8]) -> Option<&'static Cipher> {
    known_cipher(name)
        .filter(|cipher| cipher.mode == Mode::Cbc && cipher.family != Family::ChaCha20)
}

/// A block cipher keyed for a KDF, by its block size.
enum Keyed {
    Wide(Box<dyn BlockCipher>),
    Narrow(Box<dyn BlockCipher<8>>),
}

/// `family` keyed with `key`, which must be one of its lengths.
fn keyed_cipher(family: Family, key: &[u8]) -> Option<Keyed> {
    Some(match family {
        Family::Aes => Keyed::Wide(Box::new(Aes::new(key).ok()?)),
        Family::Camellia => Keyed::Wide(Box::new(Camellia::new(key).ok()?)),
        Family::Aria => Keyed::Wide(Box::new(Aria::new(key).ok()?)),
        Family::DesEde3 => Keyed::Narrow(Box::new(DesEde3::new(key.try_into().ok()?))),
        Family::DesEde => Keyed::Narrow(Box::new(DesEde::new(key.try_into().ok()?))),
        Family::ChaCha20 | Family::Null => return None,
    })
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

    /// KRB5KDF and KBKDF's CMAC take a stitched AES-CBC-HMAC name as its
    /// AES-CBC cipher (ADR 0013); SRTPKDF, which needs AES-CTR, does not.
    #[test]
    fn stitched_names_derive_as_aes_cbc() {
        let key = "hexkey:000102030405060708090a0b0c0d0e0f";
        for (cipher, kdf_name, extra) in [
            ("AES-128-CBC-HMAC-SHA256", "KRB5KDF", "hexconstant:01"),
            ("AES-128-CBC-HMAC-SHA1", "KBKDF", "mac:CMAC"),
        ] {
            let derive = |cipher: &str| {
                let cipher = format!("cipher:{cipher}");
                kdf(&[
                    "-keylen", "16", "-kdfopt", &cipher, "-kdfopt", key, "-kdfopt", extra, kdf_name,
                ])
            };
            let aes = derive("AES-128-CBC");
            assert_eq!(aes.0, 0, "{kdf_name}");
            assert_eq!(derive(cipher), aes, "{kdf_name} {cipher}");
        }
        let srtp = kdf(&[
            "-keylen",
            "16",
            "-kdfopt",
            "cipher:AES-128-CBC-HMAC-SHA1",
            "-kdfopt",
            "hexkey:E1F97A0D3E018BE0D64FA32C06DE4139",
            "-kdfopt",
            "hexsalt:0EC675AD498AFEEBB6960B3AABE6",
            "SRTPKDF",
        ]);
        assert_eq!((srtp.0, srtp.1.as_str()), (1, ""));
    }

    /// A properties parameter is matched against the default provider's
    /// properties when the digest is fetched.
    #[test]
    fn properties_match_the_default_provider() {
        let hkdf = |properties: &str| {
            kdf(&[
                "-keylen",
                "16",
                "-kdfopt",
                properties,
                "-kdfopt",
                "digest:SHA256",
                "-kdfopt",
                "key:k",
                "HKDF",
            ])
        };
        let plain = kdf(&[
            "-keylen",
            "16",
            "-kdfopt",
            "digest:SHA256",
            "-kdfopt",
            "key:k",
            "HKDF",
        ]);
        for query in [
            "properties:provider=default",
            "properties:fips=no",
            "properties:",
        ] {
            assert_eq!(hkdf(query), plain, "{query}");
        }
        assert_eq!(
            hkdf("properties:fips=yes"),
            (1, String::new(), "KDF parameter error\n".to_string())
        );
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
