//! `pkeyutl -kdf`, and the X9.42 key derivation of a DH agreement.
//!
//! `-kdf NAME` looks the name up as the oracle looks up an object, by its
//! short name and then its long name, with case significant, and derives
//! with the three KDFs it has a key context for: HKDF, TLS1-PRF, and
//! scrypt. A name of a key type that agrees keys (X25519, X448, DH, DHX)
//! makes a context with no key, whose derivation fails; any other name in
//! the oracle's object table makes none (`Error initializing context`), and
//! a name not in it is unknown. Each takes the `-pkeyopt` names its
//! context takes (EVP_PKEY_CTX_set_hkdf_md(3), EVP_PKEY_CTX_set_tls1_prf_md(3),
//! EVP_PKEY_CTX_set_scrypt_N(3)).
//!
//! A DH or DHX agreement takes `kdf-type:X942KDF-ASN1`, then derives the
//! `kdf-outlen` bytes of RFC 2631's KDF from the padded shared secret, with
//! `kdf-digest`, the key-wrap algorithm `cekalg`, and the user keying
//! material `kdf-ukm` (text) or `hexkdf-ukm` (EVP_KEYEXCH-DH(7)).

use oxi_ssl::hash::x942kdf::{self, KeyWrap, OtherInfo};
use oxi_ssl::hash::{Algorithm, hkdf, scrypt, tls1_prf};
use oxi_ssl::x509::name::object_by_name;
use zeroize::Zeroizing;

use crate::keys::{int_value, signed_magnitude, switch, text_or_hex};

/// The names of 4.1.1's objects that have no object identifier, which
/// `object_by_name` does not hold, from `openssl list -objects` ("None-OID
/// object" lines), short name and long name each.
const NAMES_WITHOUT_OID: &[&str] = &[
    "DES-EDE3",
    "des-ede3",
    "IDEA-CFB",
    "idea-cfb",
    "IDEA-ECB",
    "idea-ecb",
    "RC2-ECB",
    "rc2-ecb",
    "RC2-CFB",
    "rc2-cfb",
    "RC2-OFB",
    "rc2-ofb",
    "DES-EDE-CBC",
    "des-ede-cbc",
    "IDEA-OFB",
    "idea-ofb",
    "DES-EDE-CFB",
    "des-ede-cfb",
    "DES-EDE3-CFB",
    "des-ede3-cfb",
    "DES-EDE-OFB",
    "des-ede-ofb",
    "DES-EDE3-OFB",
    "des-ede3-ofb",
    "DESX-CBC",
    "desx-cbc",
    "BF-ECB",
    "bf-ecb",
    "BF-CFB",
    "bf-cfb",
    "BF-OFB",
    "bf-ofb",
    "RC4-40",
    "rc4-40",
    "RC2-40-CBC",
    "rc2-40-cbc",
    "CAST5-ECB",
    "cast5-ecb",
    "CAST5-CFB",
    "cast5-cfb",
    "CAST5-OFB",
    "cast5-ofb",
    "MD5-SHA1",
    "md5-sha1",
    "RC5-ECB",
    "rc5-ecb",
    "RC5-CFB",
    "rc5-cfb",
    "RC5-OFB",
    "rc5-ofb",
    "RC2-64-CBC",
    "rc2-64-cbc",
    "ISO",
    "iso",
    "NULL",
    "ITU-T",
    "itu-t",
    "JOINT-ISO-ITU-T",
    "joint-iso-itu-t",
    "AES-128-CFB1",
    "aes-128-cfb1",
    "AES-192-CFB1",
    "aes-192-cfb1",
    "AES-256-CFB1",
    "aes-256-cfb1",
    "AES-128-CFB8",
    "aes-128-cfb8",
    "AES-192-CFB8",
    "aes-192-cfb8",
    "AES-256-CFB8",
    "aes-256-cfb8",
    "DES-CFB1",
    "des-cfb1",
    "DES-CFB8",
    "des-cfb8",
    "DES-EDE3-CFB1",
    "des-ede3-cfb1",
    "DES-EDE3-CFB8",
    "des-ede3-cfb8",
    "Oakley-EC2N-3",
    "ipsec3",
    "Oakley-EC2N-4",
    "ipsec4",
    "CAMELLIA-128-CFB1",
    "camellia-128-cfb1",
    "CAMELLIA-192-CFB1",
    "camellia-192-cfb1",
    "CAMELLIA-256-CFB1",
    "camellia-256-cfb1",
    "CAMELLIA-128-CFB8",
    "camellia-128-cfb8",
    "CAMELLIA-192-CFB8",
    "camellia-192-cfb8",
    "CAMELLIA-256-CFB8",
    "camellia-256-cfb8",
    "gost89-cnt",
    "HMAC",
    "hmac",
    "CMAC",
    "cmac",
    "AES-128-CTR",
    "aes-128-ctr",
    "AES-192-CTR",
    "aes-192-ctr",
    "AES-256-CTR",
    "aes-256-ctr",
    "RC4-HMAC-MD5",
    "rc4-hmac-md5",
    "AES-128-CBC-HMAC-SHA1",
    "aes-128-cbc-hmac-sha1",
    "AES-192-CBC-HMAC-SHA1",
    "aes-192-cbc-hmac-sha1",
    "AES-256-CBC-HMAC-SHA1",
    "aes-256-cbc-hmac-sha1",
    "dh-std-kdf",
    "dh-cofactor-kdf",
    "AES-128-CBC-HMAC-SHA256",
    "aes-128-cbc-hmac-sha256",
    "AES-192-CBC-HMAC-SHA256",
    "aes-192-cbc-hmac-sha256",
    "AES-256-CBC-HMAC-SHA256",
    "aes-256-cbc-hmac-sha256",
    "AES-128-OCB",
    "aes-128-ocb",
    "AES-192-OCB",
    "aes-192-ocb",
    "AES-256-OCB",
    "aes-256-ocb",
    "gost89-cnt-12",
    "gost-mac-12",
    "gost89-cbc",
    "gost89-ecb",
    "gost89-ctr",
    "kuznyechik-ecb",
    "kuznyechik-ctr",
    "kuznyechik-ofb",
    "kuznyechik-cbc",
    "kuznyechik-cfb",
    "kuznyechik-mac",
    "ChaCha20-Poly1305",
    "chacha20-poly1305",
    "ChaCha20",
    "chacha20",
    "TLS1-PRF",
    "tls1-prf",
    "HKDF",
    "hkdf",
    "KxRSA",
    "kx-rsa",
    "KxECDHE",
    "kx-ecdhe",
    "KxDHE",
    "kx-dhe",
    "KxECDHE-PSK",
    "kx-ecdhe-psk",
    "KxDHE-PSK",
    "kx-dhe-psk",
    "KxRSA_PSK",
    "kx-rsa-psk",
    "KxPSK",
    "kx-psk",
    "KxSRP",
    "kx-srp",
    "KxGOST",
    "kx-gost",
    "AuthRSA",
    "auth-rsa",
    "AuthECDSA",
    "auth-ecdsa",
    "AuthPSK",
    "auth-psk",
    "AuthDSS",
    "auth-dss",
    "AuthGOST01",
    "auth-gost01",
    "AuthGOST12",
    "auth-gost12",
    "AuthSRP",
    "auth-srp",
    "AuthNULL",
    "auth-null",
    "Poly1305",
    "poly1305",
    "SipHash",
    "siphash",
    "KxANY",
    "kx-any",
    "AuthANY",
    "auth-any",
    "ARIA-128-CFB1",
    "aria-128-cfb1",
    "ARIA-192-CFB1",
    "aria-192-cfb1",
    "ARIA-256-CFB1",
    "aria-256-cfb1",
    "ARIA-128-CFB8",
    "aria-128-cfb8",
    "ARIA-192-CFB8",
    "aria-192-cfb8",
    "ARIA-256-CFB8",
    "aria-256-cfb8",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
    "magma-ecb",
    "magma-ctr",
    "magma-ofb",
    "magma-cbc",
    "magma-cfb",
    "magma-mac",
    "AES-128-SIV",
    "aes-128-siv",
    "AES-192-SIV",
    "aes-192-siv",
    "AES-256-SIV",
    "aes-256-siv",
    "SSHKDF",
    "sshkdf",
    "SSKDF",
    "sskdf",
    "X963KDF",
    "x963kdf",
    "X942KDF",
    "x942kdf",
    "modp_1536",
    "modp_2048",
    "modp_3072",
    "modp_4096",
    "modp_6144",
    "modp_8192",
    "KxGOST18",
    "kx-gost18",
    "brainpoolP256r1tls13",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
    "brotli",
    "Brotli compression",
    "zstd",
    "Zstandard compression",
    "AES-128-CBC-HMAC-SHA1-ETM",
    "aes-128-cbc-hmac-sha1-etm",
    "AES-192-CBC-HMAC-SHA1-ETM",
    "aes-192-cbc-hmac-sha1-etm",
    "AES-256-CBC-HMAC-SHA1-ETM",
    "aes-256-cbc-hmac-sha1-etm",
    "AES-128-CBC-HMAC-SHA256-ETM",
    "aes-128-cbc-hmac-sha256-etm",
    "AES-192-CBC-HMAC-SHA256-ETM",
    "aes-192-cbc-hmac-sha256-etm",
    "AES-256-CBC-HMAC-SHA256-ETM",
    "aes-256-cbc-hmac-sha256-etm",
    "AES-128-CBC-HMAC-SHA512-ETM",
    "aes-128-cbc-hmac-sha512-etm",
    "AES-192-CBC-HMAC-SHA512-ETM",
    "aes-192-cbc-hmac-sha512-etm",
    "AES-256-CBC-HMAC-SHA512-ETM",
    "aes-256-cbc-hmac-sha512-etm",
];

/// What `-kdf NAME` names.
pub(super) enum Lookup {
    /// A context the `-pkeyopt` values are set on.
    Found(Context),
    /// An object of the oracle's table with no context to derive with.
    Unsupported,
    /// No object of that name.
    Unknown,
}

/// The context `-kdf` derives with.
#[derive(Debug)]
pub(super) enum Context {
    Hkdf(Hkdf),
    Tls1Prf(Tls1Prf),
    Scrypt(Scrypt),
    /// A key-agreement context with no key, of a type that takes no
    /// parameters, X25519 or X448, by name: its derivation fails.
    Keyless(&'static str),
    /// A DH or DHX context with no key, by name: it takes the agreement's
    /// parameters, and its derivation fails.
    KeylessDh(&'static str, Agreement),
}

/// Looks up `name` as the oracle does for `-kdf`.
pub(super) fn lookup(name: &[u8]) -> Lookup {
    let Ok(name) = std::str::from_utf8(name) else {
        return Lookup::Unknown;
    };
    match name {
        "HKDF" | "hkdf" => Lookup::Found(Context::Hkdf(Hkdf::default())),
        "TLS1-PRF" | "tls1-prf" => Lookup::Found(Context::Tls1Prf(Tls1Prf::default())),
        "id-scrypt" | "scrypt" => Lookup::Found(Context::Scrypt(Scrypt::default())),
        "X25519" => Lookup::Found(Context::Keyless("X25519")),
        "X448" => Lookup::Found(Context::Keyless("X448")),
        "dhKeyAgreement" => Lookup::Found(Context::KeylessDh("DH", Agreement::default())),
        "dhpublicnumber" | "X9.42 DH" => {
            Lookup::Found(Context::KeylessDh("DHX", Agreement::default()))
        }
        _ if object_by_name(name).is_some() || NAMES_WITHOUT_OID.contains(&name) => {
            Lookup::Unsupported
        }
        _ => Lookup::Unknown,
    }
}

impl Context {
    /// The key type the oracle names the context by, when a peer key of
    /// another type is given.
    pub(super) fn type_name(&self) -> &'static str {
        match self {
            Self::Hkdf(_) => "HKDF",
            Self::Tls1Prf(_) => "TLS1-PRF",
            Self::Scrypt(_) => "SCRYPT",
            Self::Keyless(name) | Self::KeylessDh(name, _) => name,
        }
    }

    /// Sets `name` to `value`, as the oracle's context takes it. `None` for
    /// a name or value it refuses.
    pub(super) fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        match self {
            Self::Hkdf(hkdf) => hkdf.set(name, value),
            Self::Tls1Prf(prf) => prf.set(name, value),
            Self::Scrypt(scrypt) => scrypt.set(name, value),
            Self::Keyless(_) => None,
            Self::KeylessDh(_, agreement) => agreement.set(name, value),
        }
    }

    /// The derived key of `len` bytes, or `None` when the derivation
    /// fails. HKDF's extract-only mode gives the hash's length.
    pub(super) fn derive(&self, len: usize) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            Self::Hkdf(hkdf) => hkdf.derive(len),
            Self::Tls1Prf(prf) => prf.derive(len),
            Self::Scrypt(scrypt) => scrypt.derive(len),
            Self::Keyless(_) | Self::KeylessDh(..) => None,
        }
    }
}

/// A digest a KDF takes: any name `dgst` takes but an XOF.
fn kdf_digest(value: &[u8]) -> Option<Algorithm> {
    std::str::from_utf8(value)
        .ok()
        .and_then(Algorithm::from_name)
        .filter(|digest| !digest.is_xof())
}

/// HKDF's three modes (RFC 5869).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum HkdfMode {
    #[default]
    ExtractAndExpand,
    ExtractOnly,
    ExpandOnly,
}

/// HKDF's settings: `md`, `key`, `salt`, `info`, and `mode`, each
/// replaced when set again (`kdf -kdfopt` joins a repeated `info`; the
/// key context does not).
#[derive(Debug, Default)]
pub(super) struct Hkdf {
    digest: Option<Algorithm>,
    key: Option<Zeroizing<Vec<u8>>>,
    salt: Vec<u8>,
    info: Vec<u8>,
    mode: HkdfMode,
}

impl Hkdf {
    fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        match name {
            b"md" | b"digest" => self.digest = Some(kdf_digest(value)?),
            b"key" | b"hexkey" => self.key = Some(text_or_hex(name == b"hexkey", value)?),
            b"salt" | b"hexsalt" => self.salt = text_or_hex(name == b"hexsalt", value)?.to_vec(),
            b"info" | b"hexinfo" => self.info = text_or_hex(name == b"hexinfo", value)?.to_vec(),
            b"mode" => {
                self.mode = match value.to_ascii_uppercase().as_slice() {
                    b"EXTRACT_AND_EXPAND" => HkdfMode::ExtractAndExpand,
                    b"EXTRACT_ONLY" => HkdfMode::ExtractOnly,
                    b"EXPAND_ONLY" => HkdfMode::ExpandOnly,
                    _ => return None,
                };
            }
            b"properties" => {}
            _ => return None,
        }
        Some(())
    }

    /// Extract-only gives the pseudorandom key, the hash's length, and
    /// fails for a shorter `len`. The other modes give at most 255 hash
    /// lengths (RFC 5869), checked before the output is allocated.
    fn derive(&self, len: usize) -> Option<Zeroizing<Vec<u8>>> {
        let (digest, key) = (self.digest?, self.key.as_ref()?);
        let out_len = match self.mode {
            HkdfMode::ExtractOnly if len < digest.output_len() => return None,
            HkdfMode::ExtractOnly => digest.output_len(),
            _ if len > 255 * digest.output_len() => return None,
            _ => len,
        };
        let mut out = Zeroizing::new(vec![0u8; out_len]);
        match self.mode {
            HkdfMode::ExtractAndExpand => {
                hkdf::derive_dyn(digest, &self.salt, key, &self.info, &mut out)
            }
            HkdfMode::ExtractOnly => hkdf::extract_dyn(digest, &self.salt, key, &mut out),
            HkdfMode::ExpandOnly => hkdf::expand_dyn(digest, key, &self.info, &mut out),
        }
        .ok()?;
        Some(out)
    }
}

/// TLS1-PRF's settings: `md`, `secret`, and `seed` (joined when repeated).
#[derive(Debug, Default)]
pub(super) struct Tls1Prf {
    digest: Option<Algorithm>,
    secret: Option<Zeroizing<Vec<u8>>>,
    seed: Option<Vec<u8>>,
}

impl Tls1Prf {
    fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        match name {
            b"md" | b"digest" => self.digest = Some(kdf_digest(value)?),
            b"secret" | b"hexsecret" => {
                self.secret = Some(text_or_hex(name == b"hexsecret", value)?);
            }
            b"seed" | b"hexseed" => self
                .seed
                .get_or_insert_with(Vec::new)
                .extend_from_slice(&text_or_hex(name == b"hexseed", value)?),
            b"properties" => {}
            _ => return None,
        }
        Some(())
    }

    fn derive(&self, len: usize) -> Option<Zeroizing<Vec<u8>>> {
        let (digest, secret, seed) = (self.digest?, self.secret.as_ref()?, self.seed.as_ref()?);
        let mut out = Zeroizing::new(vec![0u8; len]);
        tls1_prf::derive_dyn(digest, secret, seed, &mut out).ok()?;
        Some(out)
    }
}

/// scrypt's settings: `pass`, `salt`, `N`, `r`, `p`, and `maxmem_bytes`,
/// each cost checked as it is set.
#[derive(Debug, Default)]
pub(super) struct Scrypt {
    pass: Option<Zeroizing<Vec<u8>>>,
    salt: Option<Vec<u8>>,
    params: Option<scrypt::Params>,
    max_memory: Option<u64>,
}

impl Scrypt {
    fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        let number = || match signed_magnitude(value)? {
            (false, number) => Some(number),
            (true, _) => None,
        };
        let params = self.params.get_or_insert_with(scrypt::Params::default);
        match name {
            b"pass" | b"hexpass" => self.pass = Some(text_or_hex(name == b"hexpass", value)?),
            b"salt" | b"hexsalt" => {
                self.salt = Some(text_or_hex(name == b"hexsalt", value)?.to_vec())
            }
            b"N" | b"n" => params.n = number().filter(|n| *n > 1 && n.is_power_of_two())?,
            b"r" => params.r = u32::try_from(number()?).ok().filter(|r| *r > 0)?,
            b"p" => params.p = u32::try_from(number()?).ok().filter(|p| *p > 0)?,
            b"maxmem_bytes" => self.max_memory = Some(number()?),
            b"properties" => {}
            _ => return None,
        }
        Some(())
    }

    /// The oracle bounds the memory alone, 1025 MiB unless `maxmem_bytes`
    /// says otherwise; the work N r p is the caller's to choose, as the
    /// `kdf` command takes it. Every limit is checked before the output is
    /// allocated.
    fn derive(&self, len: usize) -> Option<Zeroizing<Vec<u8>>> {
        let (pass, salt) = (self.pass.as_ref()?, self.salt.as_ref()?);
        let limits = scrypt::Limits {
            max_memory: self
                .max_memory
                .unwrap_or(scrypt::Limits::default().max_memory),
            max_work: u64::MAX,
        };
        let params = self.params.unwrap_or_default();
        scrypt::check(&params, &limits, len).ok()?;
        let mut out = Zeroizing::new(vec![0u8; len]);
        scrypt::derive(pass, salt, &params, &limits, &mut out).ok()?;
        Some(out)
    }
}

/// The derivation parameters of a DH or DHX agreement: `pad`, which keeps
/// the secret's leading zero bytes, and the X9.42 KDF's, which are taken
/// whether or not `kdf-type` names the KDF and used only when it does.
#[derive(Debug, Default)]
pub(super) struct Agreement {
    pub(super) pad: bool,
    x942: bool,
    digest: Option<Algorithm>,
    outlen: u64,
    ukm: Vec<u8>,
    cekalg: Option<Vec<u8>>,
}

/// What the agreement gives: the secret itself, or the KDF's output.
pub(super) enum Agreed {
    Secret,
    Derived(Option<Zeroizing<Vec<u8>>>),
}

impl Agreement {
    pub(super) fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        match name {
            // An integer that is on for every value but 0 and -1.
            b"pad" | b"dh_pad" => self.pad = switch(int_value(value)?),
            b"kdf-type" => {
                self.x942 = match value {
                    b"X942KDF-ASN1" => true,
                    b"" => false,
                    _ => return None,
                };
            }
            b"kdf-digest" => self.digest = Some(kdf_digest(value)?),
            b"kdf-digest-props" => {}
            b"kdf-outlen" => {
                self.outlen = match signed_magnitude(value)? {
                    (false, outlen) => outlen,
                    (true, _) => return None,
                };
            }
            b"kdf-ukm" | b"hexkdf-ukm" => {
                self.ukm = text_or_hex(name == b"hexkdf-ukm", value)?.to_vec();
            }
            b"cekalg" => self.cekalg = Some(value.to_vec()),
            _ => return None,
        }
        Some(())
    }

    /// The length of what the agreement writes, when the X9.42 KDF runs.
    pub(super) fn kdf_len(&self) -> Option<u64> {
        self.x942.then_some(self.outlen)
    }

    /// The KDF's output from `secret`, the shared secret padded to the
    /// length of `p`, when `kdf-type` named the KDF. Nothing is derived
    /// for a length of 0; otherwise the digest and a key-wrap algorithm
    /// must be known.
    pub(super) fn derive(&self, secret: &[u8]) -> Agreed {
        if !self.x942 {
            return Agreed::Secret;
        }
        Agreed::Derived(self.x942_derive(secret))
    }

    fn x942_derive(&self, secret: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let len = x942_outlen(self.outlen)?;
        if len == 0 {
            return Some(Zeroizing::new(Vec::new()));
        }
        let digest = self.digest?;
        let wrap = self
            .cekalg
            .as_deref()
            .and_then(|name| std::str::from_utf8(name).ok())
            .and_then(KeyWrap::from_name)?;
        let other = OtherInfo {
            party_u_info: &self.ukm,
            ..OtherInfo::default()
        };
        let mut out = Zeroizing::new(vec![0u8; len]);
        x942kdf::derive_dyn(digest, secret, wrap, &other, &mut out).ok()?;
        Some(out)
    }
}

/// The longest X9.42 output a DH agreement derives, 2^30 bytes: 4.1.1
/// refuses a longer one with `Key derivation failed` (found by bisection).
const MAX_X942_OUTLEN: usize = 1 << 30;

/// The length of `kdf-outlen` bytes of X9.42 output, or `None` past
/// [`MAX_X942_OUTLEN`].
fn x942_outlen(outlen: u64) -> Option<usize> {
    usize::try_from(outlen)
        .ok()
        .filter(|len| *len <= MAX_X942_OUTLEN)
}

#[cfg(test)]
mod tests {
    use super::{Context, Lookup, lookup, x942_outlen};

    /// The X9.42 KDF derives up to 2^30 bytes, a length no test can afford
    /// to derive, and refuses one more.
    #[test]
    fn the_x942_kdf_stops_at_2_to_the_30_bytes() {
        assert_eq!(x942_outlen(1 << 30), Some(1 << 30));
        assert_eq!(x942_outlen((1 << 30) + 1), None);
        assert_eq!(x942_outlen(u64::MAX), None);
    }

    fn context(name: &[u8], settings: &[(&[u8], &[u8])]) -> Context {
        let Lookup::Found(mut context) = lookup(name) else {
            panic!("{name:?} has a context");
        };
        for (setting, value) in settings {
            assert_eq!(context.set(setting, value), Some(()), "{setting:?}");
        }
        context
    }

    /// Extract-only gives the hash's length, and fails for a shorter
    /// `-kdflen`.
    #[test]
    fn extract_only_gives_the_hash_length() {
        let hkdf = context(
            b"HKDF",
            &[
                (b"md", b"SHA256"),
                (b"key", b"k"),
                (b"mode", b"EXTRACT_ONLY"),
            ],
        );
        assert!(hkdf.derive(31).is_none());
        for len in [32, 100] {
            assert_eq!(hkdf.derive(len).map(|out| out.len()), Some(32));
        }
    }

    /// scrypt's N is a power of two above 1, refused when it is set.
    #[test]
    fn scrypt_takes_powers_of_two_above_1() {
        let Lookup::Found(mut scrypt) = lookup(b"scrypt") else {
            panic!("scrypt has a context");
        };
        for refused in [&b"0"[..], b"1", b"3", b"-2"] {
            assert_eq!(scrypt.set(b"N", refused), None, "{refused:?}");
        }
        for taken in [&b"2"[..], b"1024", b"0x400"] {
            assert_eq!(scrypt.set(b"N", taken), Some(()), "{taken:?}");
        }
    }

    /// An output no derivation can give fails before it is allocated: an
    /// allocation of `usize::MAX` bytes would panic, and one of 2 GB took
    /// 2 GB and two seconds to fail where the oracle took none.
    #[test]
    fn an_impossible_output_fails_before_it_is_allocated() {
        for mode in [&b"EXTRACT_AND_EXPAND"[..], b"EXPAND_ONLY"] {
            let hkdf = context(
                b"HKDF",
                &[(b"md", b"SHA256"), (b"key", b"k"), (b"mode", mode)],
            );
            assert!(hkdf.derive(usize::MAX).is_none());
            assert!(hkdf.derive(255 * 32 + 1).is_none());
            assert_eq!(hkdf.derive(255 * 32).map(|out| out.len()), Some(255 * 32));
        }
        // N = 2^16 with r = 1 breaks RFC 7914's N < 2^(16 r).
        let scrypt = context(
            b"scrypt",
            &[
                (b"pass", b"p"),
                (b"salt", b"s"),
                (b"N", b"65536"),
                (b"r", b"1"),
            ],
        );
        assert!(scrypt.derive(isize::MAX as usize + 1).is_none());
    }
}
