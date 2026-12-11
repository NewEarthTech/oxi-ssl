//! The objects OpenSSL 4.1.1 knows by name, as `pkcs12 -keypbe` and
//! `-certpbe` and `pkcs8 -v1` look a scheme's name up: by short name, long
//! name or number, the objects that have an identifier, and by short or
//! long name the ones that have none, which `openssl list -objects` lists
//! (`# None-OID object: SHORT, LONG`), duplicates dropped.

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::name::{object_by_name, object_name};

use crate::x509v3::dotted;

/// An object the oracle knows by a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Object {
    /// One with an object identifier.
    Oid(ObjectIdentifier),
    /// One with none.
    WithoutOid,
}

/// The object `name` names, as the oracle looks one up for a scheme's
/// name: a short or long name with case significant, or a number read as
/// the oracle reads one (`x509v3::dotted`: a dot or a space separates
/// arcs, one at the very end is dropped, and arcs after the first may have
/// leading zeros) of an object it has a name for. `None` for a name it
/// does not know, such as a cipher's alias (`aes128`) or an identifier no
/// object has (`1.2.3.4`).
pub(crate) fn lookup(name: &str) -> Option<Object> {
    if let Some(oid) = object_by_name(name) {
        return Some(Object::Oid(oid));
    }
    if let Some(oid) = dotted(name)
        .and_then(|text| text.parse::<ObjectIdentifier>().ok())
        .filter(|oid| object_name(oid).is_some())
    {
        return Some(Object::Oid(oid));
    }
    without_oid(name).then_some(Object::WithoutOid)
}

/// Each object's short and long name.
const WITHOUT_OID: &[(&str, &str)] = &[
    ("DES-EDE3", "des-ede3"),
    ("IDEA-CFB", "idea-cfb"),
    ("IDEA-ECB", "idea-ecb"),
    ("RC2-ECB", "rc2-ecb"),
    ("RC2-CFB", "rc2-cfb"),
    ("RC2-OFB", "rc2-ofb"),
    ("DES-EDE-CBC", "des-ede-cbc"),
    ("IDEA-OFB", "idea-ofb"),
    ("DES-EDE-CFB", "des-ede-cfb"),
    ("DES-EDE3-CFB", "des-ede3-cfb"),
    ("DES-EDE-OFB", "des-ede-ofb"),
    ("DES-EDE3-OFB", "des-ede3-ofb"),
    ("DESX-CBC", "desx-cbc"),
    ("BF-ECB", "bf-ecb"),
    ("BF-CFB", "bf-cfb"),
    ("BF-OFB", "bf-ofb"),
    ("RC4-40", "rc4-40"),
    ("RC2-40-CBC", "rc2-40-cbc"),
    ("CAST5-ECB", "cast5-ecb"),
    ("CAST5-CFB", "cast5-cfb"),
    ("CAST5-OFB", "cast5-ofb"),
    ("MD5-SHA1", "md5-sha1"),
    ("RC5-ECB", "rc5-ecb"),
    ("RC5-CFB", "rc5-cfb"),
    ("RC5-OFB", "rc5-ofb"),
    ("RC2-64-CBC", "rc2-64-cbc"),
    ("ISO", "iso"),
    ("NULL", "NULL"),
    ("ITU-T", "itu-t"),
    ("JOINT-ISO-ITU-T", "joint-iso-itu-t"),
    ("AES-128-CFB1", "aes-128-cfb1"),
    ("AES-192-CFB1", "aes-192-cfb1"),
    ("AES-256-CFB1", "aes-256-cfb1"),
    ("AES-128-CFB8", "aes-128-cfb8"),
    ("AES-192-CFB8", "aes-192-cfb8"),
    ("AES-256-CFB8", "aes-256-cfb8"),
    ("DES-CFB1", "des-cfb1"),
    ("DES-CFB8", "des-cfb8"),
    ("DES-EDE3-CFB1", "des-ede3-cfb1"),
    ("DES-EDE3-CFB8", "des-ede3-cfb8"),
    ("Oakley-EC2N-3", "ipsec3"),
    ("Oakley-EC2N-4", "ipsec4"),
    ("CAMELLIA-128-CFB1", "camellia-128-cfb1"),
    ("CAMELLIA-192-CFB1", "camellia-192-cfb1"),
    ("CAMELLIA-256-CFB1", "camellia-256-cfb1"),
    ("CAMELLIA-128-CFB8", "camellia-128-cfb8"),
    ("CAMELLIA-192-CFB8", "camellia-192-cfb8"),
    ("CAMELLIA-256-CFB8", "camellia-256-cfb8"),
    ("gost89-cnt", "gost89-cnt"),
    ("HMAC", "hmac"),
    ("CMAC", "cmac"),
    ("AES-128-CTR", "aes-128-ctr"),
    ("AES-192-CTR", "aes-192-ctr"),
    ("AES-256-CTR", "aes-256-ctr"),
    ("RC4-HMAC-MD5", "rc4-hmac-md5"),
    ("AES-128-CBC-HMAC-SHA1", "aes-128-cbc-hmac-sha1"),
    ("AES-192-CBC-HMAC-SHA1", "aes-192-cbc-hmac-sha1"),
    ("AES-256-CBC-HMAC-SHA1", "aes-256-cbc-hmac-sha1"),
    ("dh-std-kdf", "dh-std-kdf"),
    ("dh-cofactor-kdf", "dh-cofactor-kdf"),
    ("AES-128-CBC-HMAC-SHA256", "aes-128-cbc-hmac-sha256"),
    ("AES-192-CBC-HMAC-SHA256", "aes-192-cbc-hmac-sha256"),
    ("AES-256-CBC-HMAC-SHA256", "aes-256-cbc-hmac-sha256"),
    ("AES-128-OCB", "aes-128-ocb"),
    ("AES-192-OCB", "aes-192-ocb"),
    ("AES-256-OCB", "aes-256-ocb"),
    ("gost89-cnt-12", "gost89-cnt-12"),
    ("gost-mac-12", "gost-mac-12"),
    ("gost89-cbc", "gost89-cbc"),
    ("gost89-ecb", "gost89-ecb"),
    ("gost89-ctr", "gost89-ctr"),
    ("kuznyechik-ecb", "kuznyechik-ecb"),
    ("kuznyechik-ctr", "kuznyechik-ctr"),
    ("kuznyechik-ofb", "kuznyechik-ofb"),
    ("kuznyechik-cbc", "kuznyechik-cbc"),
    ("kuznyechik-cfb", "kuznyechik-cfb"),
    ("kuznyechik-mac", "kuznyechik-mac"),
    ("ChaCha20-Poly1305", "chacha20-poly1305"),
    ("ChaCha20", "chacha20"),
    ("TLS1-PRF", "tls1-prf"),
    ("HKDF", "hkdf"),
    ("KxRSA", "kx-rsa"),
    ("KxECDHE", "kx-ecdhe"),
    ("KxDHE", "kx-dhe"),
    ("KxECDHE-PSK", "kx-ecdhe-psk"),
    ("KxDHE-PSK", "kx-dhe-psk"),
    ("KxRSA_PSK", "kx-rsa-psk"),
    ("KxPSK", "kx-psk"),
    ("KxSRP", "kx-srp"),
    ("KxGOST", "kx-gost"),
    ("AuthRSA", "auth-rsa"),
    ("AuthECDSA", "auth-ecdsa"),
    ("AuthPSK", "auth-psk"),
    ("AuthDSS", "auth-dss"),
    ("AuthGOST01", "auth-gost01"),
    ("AuthGOST12", "auth-gost12"),
    ("AuthSRP", "auth-srp"),
    ("AuthNULL", "auth-null"),
    ("Poly1305", "poly1305"),
    ("SipHash", "siphash"),
    ("KxANY", "kx-any"),
    ("AuthANY", "auth-any"),
    ("ARIA-128-CFB1", "aria-128-cfb1"),
    ("ARIA-192-CFB1", "aria-192-cfb1"),
    ("ARIA-256-CFB1", "aria-256-cfb1"),
    ("ARIA-128-CFB8", "aria-128-cfb8"),
    ("ARIA-192-CFB8", "aria-192-cfb8"),
    ("ARIA-256-CFB8", "aria-256-cfb8"),
    ("ffdhe2048", "ffdhe2048"),
    ("ffdhe3072", "ffdhe3072"),
    ("ffdhe4096", "ffdhe4096"),
    ("ffdhe6144", "ffdhe6144"),
    ("ffdhe8192", "ffdhe8192"),
    ("magma-ecb", "magma-ecb"),
    ("magma-ctr", "magma-ctr"),
    ("magma-ofb", "magma-ofb"),
    ("magma-cbc", "magma-cbc"),
    ("magma-cfb", "magma-cfb"),
    ("magma-mac", "magma-mac"),
    ("AES-128-SIV", "aes-128-siv"),
    ("AES-192-SIV", "aes-192-siv"),
    ("AES-256-SIV", "aes-256-siv"),
    ("SSHKDF", "sshkdf"),
    ("SSKDF", "sskdf"),
    ("X963KDF", "x963kdf"),
    ("X942KDF", "x942kdf"),
    ("modp_1536", "modp_1536"),
    ("modp_2048", "modp_2048"),
    ("modp_3072", "modp_3072"),
    ("modp_4096", "modp_4096"),
    ("modp_6144", "modp_6144"),
    ("modp_8192", "modp_8192"),
    ("KxGOST18", "kx-gost18"),
    ("brainpoolP256r1tls13", "brainpoolP256r1tls13"),
    ("brainpoolP384r1tls13", "brainpoolP384r1tls13"),
    ("brainpoolP512r1tls13", "brainpoolP512r1tls13"),
    ("brotli", "Brotli compression"),
    ("zstd", "Zstandard compression"),
    ("AES-128-CBC-HMAC-SHA1-ETM", "aes-128-cbc-hmac-sha1-etm"),
    ("AES-192-CBC-HMAC-SHA1-ETM", "aes-192-cbc-hmac-sha1-etm"),
    ("AES-256-CBC-HMAC-SHA1-ETM", "aes-256-cbc-hmac-sha1-etm"),
    ("AES-128-CBC-HMAC-SHA256-ETM", "aes-128-cbc-hmac-sha256-etm"),
    ("AES-192-CBC-HMAC-SHA256-ETM", "aes-192-cbc-hmac-sha256-etm"),
    ("AES-256-CBC-HMAC-SHA256-ETM", "aes-256-cbc-hmac-sha256-etm"),
    ("AES-128-CBC-HMAC-SHA512-ETM", "aes-128-cbc-hmac-sha512-etm"),
    ("AES-192-CBC-HMAC-SHA512-ETM", "aes-192-cbc-hmac-sha512-etm"),
    ("AES-256-CBC-HMAC-SHA512-ETM", "aes-256-cbc-hmac-sha512-etm"),
];

/// The long name of the object without an object identifier whose short
/// name is `short`, with case significant.
pub(crate) fn long_name_without_oid(short: &str) -> Option<&'static str> {
    WITHOUT_OID
        .iter()
        .find(|&&(known, _)| known == short)
        .map(|&(_, long)| long)
}

/// Whether `name` is the short or the long name of an object without an
/// object identifier, with case significant.
fn without_oid(name: &str) -> bool {
    WITHOUT_OID
        .iter()
        .any(|&(short, long)| short == name || long == name)
}
