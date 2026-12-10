//! The names `req -cipher` takes, as OpenSSL 4.1.1 looks a cipher up by
//! name: every cipher its own table names, `openssl list
//! -cipher-algorithms` under `Legacy:`, and the names its default provider
//! gives the same ciphers, in any letter case; or the object identifier of
//! one of them. The legacy provider's ciphers are among them, and the
//! authenticated ones, but not ciphertext stealing, SIV, the inverse key
//! wraps or `NULL`, which have no name in that table.
//!
//! The oracle takes the name as it reads the command line and only finds
//! out as it writes the key whether it can encrypt under it, so a cipher
//! PBES2 does not run leaves `-keyout` empty: one its default provider
//! does not have fails before it asks for the passphrase, any other after.

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::name::object_name;

use crate::commands::key_cipher::{self, Refusal};

/// Every name `req -cipher` takes, in capitals, sorted, as the oracle's
/// `req` was measured to take them.
#[rustfmt::skip]
const NAMES: &[&str] = &[
    "AES-128-CBC", "AES-128-CBC-HMAC-SHA1", "AES-128-CBC-HMAC-SHA256", "AES-128-CCM",
    "AES-128-CFB", "AES-128-CFB1", "AES-128-CFB8", "AES-128-CTR", "AES-128-ECB", "AES-128-GCM",
    "AES-128-OCB", "AES-128-OFB", "AES-128-WRAP", "AES-128-WRAP-PAD", "AES-128-XTS", "AES-192-CBC",
    "AES-192-CCM", "AES-192-CFB", "AES-192-CFB1", "AES-192-CFB8", "AES-192-CTR", "AES-192-ECB",
    "AES-192-GCM", "AES-192-OCB", "AES-192-OFB", "AES-192-WRAP", "AES-192-WRAP-PAD", "AES-256-CBC",
    "AES-256-CBC-HMAC-SHA1", "AES-256-CBC-HMAC-SHA256", "AES-256-CCM", "AES-256-CFB",
    "AES-256-CFB1", "AES-256-CFB8", "AES-256-CTR", "AES-256-ECB", "AES-256-GCM", "AES-256-OCB",
    "AES-256-OFB", "AES-256-WRAP", "AES-256-WRAP-PAD", "AES-256-XTS", "AES128", "AES128-WRAP",
    "AES128-WRAP-PAD", "AES192", "AES192-WRAP", "AES192-WRAP-PAD", "AES256", "AES256-WRAP",
    "AES256-WRAP-PAD", "ARIA-128-CBC", "ARIA-128-CCM", "ARIA-128-CFB", "ARIA-128-CFB1",
    "ARIA-128-CFB8", "ARIA-128-CTR", "ARIA-128-ECB", "ARIA-128-GCM", "ARIA-128-OFB",
    "ARIA-192-CBC", "ARIA-192-CCM", "ARIA-192-CFB", "ARIA-192-CFB1", "ARIA-192-CFB8",
    "ARIA-192-CTR", "ARIA-192-ECB", "ARIA-192-GCM", "ARIA-192-OFB", "ARIA-256-CBC", "ARIA-256-CCM",
    "ARIA-256-CFB", "ARIA-256-CFB1", "ARIA-256-CFB8", "ARIA-256-CTR", "ARIA-256-ECB",
    "ARIA-256-GCM", "ARIA-256-OFB", "ARIA128", "ARIA192", "ARIA256", "BF", "BF-CBC", "BF-CFB",
    "BF-ECB", "BF-OFB", "BLOWFISH", "CAMELLIA-128-CBC", "CAMELLIA-128-CFB", "CAMELLIA-128-CFB1",
    "CAMELLIA-128-CFB8", "CAMELLIA-128-CTR", "CAMELLIA-128-ECB", "CAMELLIA-128-OFB",
    "CAMELLIA-192-CBC", "CAMELLIA-192-CFB", "CAMELLIA-192-CFB1", "CAMELLIA-192-CFB8",
    "CAMELLIA-192-CTR", "CAMELLIA-192-ECB", "CAMELLIA-192-OFB", "CAMELLIA-256-CBC",
    "CAMELLIA-256-CFB", "CAMELLIA-256-CFB1", "CAMELLIA-256-CFB8", "CAMELLIA-256-CTR",
    "CAMELLIA-256-ECB", "CAMELLIA-256-OFB", "CAMELLIA128", "CAMELLIA192", "CAMELLIA256", "CAST",
    "CAST-CBC", "CAST5-CBC", "CAST5-CFB", "CAST5-ECB", "CAST5-OFB", "CHACHA20",
    "CHACHA20-POLY1305", "DES", "DES-CBC", "DES-CFB", "DES-CFB1", "DES-CFB8", "DES-ECB", "DES-EDE",
    "DES-EDE-CBC", "DES-EDE-CFB", "DES-EDE-ECB", "DES-EDE-OFB", "DES-EDE3", "DES-EDE3-CBC",
    "DES-EDE3-CFB", "DES-EDE3-CFB1", "DES-EDE3-CFB8", "DES-EDE3-ECB", "DES-EDE3-OFB", "DES-OFB",
    "DES3", "DES3-WRAP", "DESX", "DESX-CBC", "ID-AES128-CCM", "ID-AES128-GCM", "ID-AES128-WRAP",
    "ID-AES128-WRAP-PAD", "ID-AES192-CCM", "ID-AES192-GCM", "ID-AES192-WRAP", "ID-AES192-WRAP-PAD",
    "ID-AES256-CCM", "ID-AES256-GCM", "ID-AES256-WRAP", "ID-AES256-WRAP-PAD",
    "ID-SMIME-ALG-CMS3DESWRAP", "IDEA", "IDEA-CBC", "IDEA-CFB", "IDEA-ECB", "IDEA-OFB", "RC2",
    "RC2-128", "RC2-40", "RC2-40-CBC", "RC2-64", "RC2-64-CBC", "RC2-CBC", "RC2-CFB", "RC2-ECB",
    "RC2-OFB", "RC4", "RC4-40", "RC4-HMAC-MD5", "SEED", "SEED-CBC", "SEED-CFB", "SEED-ECB",
    "SEED-OFB", "SM4", "SM4-CBC", "SM4-CFB", "SM4-CFB128", "SM4-CTR", "SM4-ECB", "SM4-OFB",
    "SM4-OFB128",
];

/// Whether `req -cipher` takes `name`: one of [`NAMES`] in any letter
/// case, or the dotted identifier of an object one of them names.
pub(super) fn takes(name: &[u8]) -> bool {
    names(name).next().is_some()
}

/// Whether the oracle's default provider has the cipher `name` names, so
/// that it asks for the passphrase before it fails to write a key under a
/// cipher PBES2 does not run: any cipher the key commands do not refuse as
/// unknown (`key_cipher::lookup`), by `name` or by the names of its object.
pub(super) fn fetched(name: &[u8]) -> bool {
    names(name).any(|name| key_cipher::lookup(name.as_bytes()) != Err(Refusal::Unknown))
}

/// The names in [`NAMES`] that `name` is or whose object it identifies.
fn names(name: &[u8]) -> impl Iterator<Item = &str> {
    let text = std::str::from_utf8(name).unwrap_or_default();
    let object = text
        .parse::<ObjectIdentifier>()
        .ok()
        .and_then(|oid| object_name(&oid));
    let candidates = match object {
        Some((short, long)) => [Some(short), Some(long)],
        None => [Some(text), None],
    };
    candidates
        .into_iter()
        .flatten()
        .filter(|name| !name.is_empty() && known(name))
}

fn known(name: &str) -> bool {
    NAMES
        .binary_search(&name.to_ascii_uppercase().as_str())
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::{NAMES, fetched, takes};

    #[test]
    fn the_names_are_sorted_capitals() {
        assert!(NAMES.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(NAMES.iter().all(|name| *name == name.to_ascii_uppercase()));
    }

    /// Names in any case and the identifiers of their objects are taken;
    /// ciphertext stealing, SIV, `NULL`, a digest, an unknown identifier
    /// and one with a leading zero are not. The legacy provider's ciphers
    /// are taken but not fetched; the default provider's are fetched,
    /// whether PBES2 runs them or not.
    #[test]
    fn req_takes_the_oracles_cipher_names() {
        for name in [
            "aes-128-cbc",
            "Aes-128-Gcm",
            "rc4",
            "BF-cbc",
            "seed",
            "des",
            "chacha20",
            "id-aes128-wrap-pad",
            "des-ede",
            "DES3-WRAP",
            "sm4-cfb128",
            "1.2.840.113549.3.7",
            "1.3.14.3.2.7",
            "1.2.840.113549.3.4",
            "2.16.840.1.101.3.4.1.6",
        ] {
            assert!(takes(name.as_bytes()), "{name}");
        }
        for name in [
            "aes-128-cbc-cts",
            "aes-128-siv",
            "aes-128-gcm-siv",
            "aes-128-wrap-inv",
            "NULL",
            "sha256",
            "bogus",
            "",
            "1.2.3.4",
            "1.2.840.113549.3.07",
            "2.5.4.3",
            "1.2.156.10197.1.104.8",
        ] {
            assert!(!takes(name.as_bytes()), "{name}");
        }
        for (name, expected) in [
            ("aes-128-gcm", true),
            ("aes-128-ctr", true),
            ("2.16.840.1.101.3.4.1.6", true),
            ("SM4-OFB128", true),
            ("rc4", false),
            ("bf", false),
            ("1.3.14.3.2.7", false),
            ("bogus", false),
        ] {
            assert_eq!(fetched(name.as_bytes()), expected, "{name}");
        }
    }
}
