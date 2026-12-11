//! `list`: the commands and algorithms oxi-ssl provides (openssl-list(1)).
//!
//! The standard, digest and cipher commands and each command's options; the
//! digest, KDF, MAC, cipher, asymmetric cipher, signature, key exchange and
//! KEM algorithms; the TLS signature schemes and groups; the key types the
//! key commands take; and the objects oxi-ssl knows by name. The oracle
//! lists what its default provider holds, so its listings name algorithms
//! oxi-ssl does not implement. These tables are the oracle's entries, in its
//! order and layout, for the algorithms the oxi-ssl libraries implement,
//! whether or not a command runs them: `enc` runs no AEAD, but the ciphers
//! table names AES-GCM. Each table says what it leaves out. The options
//! that describe OpenSSL's provider machinery and build configuration
//! (`-providers`, `-key-managers`, `-encoders`, `-disabled` and the rest)
//! are out of scope (ADR 0012) and unknown here. The provider options are
//! read as ADR 0012 places them ([`Providers::take`]), and change no table.

mod objects;

use super::params::{self, Kind, Providers, Settable};
use super::{CIPHER_COMMANDS, DIGEST_COMMANDS, STANDARD, columns, usage_error};
use crate::Io;
use crate::keys::file::Output;
use crate::keys::table::{KEY_TYPES, KeyType};
use crate::opts::{Entry, Opt, ParseError, Parsed, Spec, Token, Value};
use oxi_ssl::hash::{Algorithm, MessageDigest};
use oxi_ssl::pkcs::KeyAlgorithm;
use oxi_ssl::tls::{GroupKind, NamedGroup, SignatureScheme};
use oxi_ssl::x509::name::{object_by_name, object_name};

pub(super) const SPEC: Spec = Spec {
    command: "list",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Output options"),
        Entry::flag("1", "List in one column"),
        Entry::flag("verbose", "Verbose listing"),
        Entry::opt("select", Value::Str, "Select a single algorithm"),
        Entry::flag("commands", "List of standard commands"),
        Entry::flag("standard-commands", "List of standard commands"),
        Entry::flag("all-algorithms", "List of all algorithms"),
        Entry::flag(
            "digest-commands",
            "List of message digest commands (deprecated)",
        ),
        Entry::flag("digest-algorithms", "List of message digest algorithms"),
        Entry::flag(
            "kdf-algorithms",
            "List of key derivation and pseudo random function algorithms",
        ),
        Entry::flag(
            "mac-algorithms",
            "List of message authentication code algorithms",
        ),
        Entry::flag("cipher-commands", "List of cipher commands (deprecated)"),
        Entry::flag("cipher-algorithms", "List of symmetric cipher algorithms"),
        Entry::flag("key-exchange-algorithms", "List of key exchange algorithms"),
        Entry::flag(
            "kem-algorithms",
            "List of key encapsulation mechanism algorithms",
        ),
        Entry::flag("signature-algorithms", "List of signature algorithms"),
        Entry::flag(
            "tls-signature-algorithms",
            "List of TLS signature algorithms",
        ),
        Entry::flag(
            "asymcipher-algorithms",
            "List of asymmetric cipher algorithms",
        ),
        Entry::flag("public-key-algorithms", "List of public key algorithms"),
        Entry::flag("tls-groups", "List implemented TLS key exchange 'groups'"),
        Entry::flag(
            "all-tls-groups",
            "List implemented TLS key exchange 'groups' and all aliases",
        ),
        Entry::flag(
            "tls1_2",
            "When listing 'groups', list those compatible with TLS1.2",
        ),
        Entry::flag(
            "tls1_3",
            "When listing 'groups', list those compatible with TLS1.3",
        ),
        Entry::opt("options", Value::Str, "List options for specified command"),
        Entry::flag("objects", "List built in objects (OID<->name mappings)"),
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
    ],
};

/// One line of `-objects`, by the object's short name: an object with an
/// object identifier, or one without (`# None-OID object:`).
#[derive(Clone, Copy, Debug)]
enum Listed {
    Oid(&'static str),
    Bare(&'static str),
}

/// The `-digest-algorithms` entries, in the order the oracle prints them:
/// each digest's object identifier, then its names in ASCII order. The
/// oracle braces a list of several names and prints a lone name bare.
const PROVIDED: &[(MessageDigest, &str)] = &[
    (
        MessageDigest::Hash(Algorithm::Sha3_512),
        "2.16.840.1.101.3.4.2.10, SHA3-512",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha512_256),
        "2.16.840.1.101.3.4.2.6, SHA-512/256, SHA2-512/256, SHA512-256",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha224),
        "2.16.840.1.101.3.4.2.4, SHA-224, SHA2-224, SHA224",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha1),
        "1.3.14.3.2.26, SHA-1, SHA1, SSL3-SHA1",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha3_224),
        "2.16.840.1.101.3.4.2.7, SHA3-224",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha3_384),
        "2.16.840.1.101.3.4.2.9, SHA3-384",
    ),
    (
        MessageDigest::Hash(Algorithm::Ripemd160),
        "1.3.36.3.2.1, RIPEMD, RIPEMD-160, RIPEMD160, RMD160",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha512),
        "2.16.840.1.101.3.4.2.3, SHA-512, SHA2-512, SHA512",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha512_224),
        "2.16.840.1.101.3.4.2.5, SHA-512/224, SHA2-512/224, SHA512-224",
    ),
    (
        MessageDigest::Hash(Algorithm::Shake256),
        "2.16.840.1.101.3.4.2.12, SHAKE-256, SHAKE256",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha384),
        "2.16.840.1.101.3.4.2.2, SHA-384, SHA2-384, SHA384",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha3_256),
        "2.16.840.1.101.3.4.2.8, SHA3-256",
    ),
    (
        MessageDigest::Hash(Algorithm::Md5),
        "1.2.840.113549.2.5, MD5, SSL3-MD5",
    ),
    (
        MessageDigest::Hash(Algorithm::Blake2s256),
        "1.3.6.1.4.1.1722.12.2.2.8, BLAKE2S-256, BLAKE2s256",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha256),
        "2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256",
    ),
    (
        MessageDigest::Hash(Algorithm::Blake2b512),
        "1.3.6.1.4.1.1722.12.2.1.16, BLAKE2B-512, BLAKE2b512",
    ),
    (MessageDigest::Hash(Algorithm::Md5Sha1), "MD5-SHA1"),
    (
        MessageDigest::Hash(Algorithm::Shake128),
        "2.16.840.1.101.3.4.2.11, SHAKE-128, SHAKE128",
    ),
    (
        MessageDigest::Hash(Algorithm::Sha256_192),
        "SHA-256/192, SHA2-256/192, SHA256-192",
    ),
    (MessageDigest::Hash(Algorithm::Keccak224), "KECCAK-224"),
    (MessageDigest::Hash(Algorithm::Keccak256), "KECCAK-256"),
    (MessageDigest::Hash(Algorithm::Keccak384), "KECCAK-384"),
    (MessageDigest::Hash(Algorithm::Keccak512), "KECCAK-512"),
    (
        MessageDigest::KeccakKmac128,
        "CSHAKE-KECCAK-128, KECCAK-KMAC-128, KECCAK-KMAC128",
    ),
    (
        MessageDigest::KeccakKmac256,
        "CSHAKE-KECCAK-256, KECCAK-KMAC-256, KECCAK-KMAC256",
    ),
    (MessageDigest::CShake128, "CSHAKE-128, CSHAKE128"),
    (MessageDigest::CShake256, "CSHAKE-256, CSHAKE256"),
    (MessageDigest::Null, "NULL"),
    (MessageDigest::MlDsaMu, "ML-DSA-MU"),
];

/// The `-cipher-algorithms` legacy entries, in the oracle's order: each
/// cipher's name, and each alias as `alias => NAME`. Left out are the
/// ciphers no oxi-ssl library implements: SM4 (tier 4) and the legacy
/// provider's (Blowfish, CAST5, IDEA, RC2, RC4, SEED, single DES and
/// DESX). The stitched AES-CBC-HMAC names are listed, as names CMAC and
/// KRB5KDF take (ADR 0013).
const LEGACY_CIPHERS: &[&str] = &[
    "AES-128-CBC",
    "AES-128-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "id-aes128-CCM",
    "AES-128-CFB",
    "AES-128-CFB1",
    "AES-128-CFB8",
    "AES-128-CTR",
    "AES-128-ECB",
    "id-aes128-GCM",
    "AES-128-OCB",
    "AES-128-OFB",
    "AES-128-XTS",
    "AES-192-CBC",
    "id-aes192-CCM",
    "AES-192-CFB",
    "AES-192-CFB1",
    "AES-192-CFB8",
    "AES-192-CTR",
    "AES-192-ECB",
    "id-aes192-GCM",
    "AES-192-OCB",
    "AES-192-OFB",
    "AES-256-CBC",
    "AES-256-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA256",
    "id-aes256-CCM",
    "AES-256-CFB",
    "AES-256-CFB1",
    "AES-256-CFB8",
    "AES-256-CTR",
    "AES-256-ECB",
    "id-aes256-GCM",
    "AES-256-OCB",
    "AES-256-OFB",
    "AES-256-XTS",
    "aes128 => AES-128-CBC",
    "aes128-wrap => id-aes128-wrap",
    "aes128-wrap-pad => id-aes128-wrap-pad",
    "aes192 => AES-192-CBC",
    "aes192-wrap => id-aes192-wrap",
    "aes192-wrap-pad => id-aes192-wrap-pad",
    "aes256 => AES-256-CBC",
    "aes256-wrap => id-aes256-wrap",
    "aes256-wrap-pad => id-aes256-wrap-pad",
    "ARIA-128-CBC",
    "ARIA-128-CCM",
    "ARIA-128-CFB",
    "ARIA-128-CFB1",
    "ARIA-128-CFB8",
    "ARIA-128-CTR",
    "ARIA-128-ECB",
    "ARIA-128-GCM",
    "ARIA-128-OFB",
    "ARIA-192-CBC",
    "ARIA-192-CCM",
    "ARIA-192-CFB",
    "ARIA-192-CFB1",
    "ARIA-192-CFB8",
    "ARIA-192-CTR",
    "ARIA-192-ECB",
    "ARIA-192-GCM",
    "ARIA-192-OFB",
    "ARIA-256-CBC",
    "ARIA-256-CCM",
    "ARIA-256-CFB",
    "ARIA-256-CFB1",
    "ARIA-256-CFB8",
    "ARIA-256-CTR",
    "ARIA-256-ECB",
    "ARIA-256-GCM",
    "ARIA-256-OFB",
    "aria128 => ARIA-128-CBC",
    "aria192 => ARIA-192-CBC",
    "aria256 => ARIA-256-CBC",
    "CAMELLIA-128-CBC",
    "CAMELLIA-128-CFB",
    "CAMELLIA-128-CFB1",
    "CAMELLIA-128-CFB8",
    "CAMELLIA-128-CTR",
    "CAMELLIA-128-ECB",
    "CAMELLIA-128-OFB",
    "CAMELLIA-192-CBC",
    "CAMELLIA-192-CFB",
    "CAMELLIA-192-CFB1",
    "CAMELLIA-192-CFB8",
    "CAMELLIA-192-CTR",
    "CAMELLIA-192-ECB",
    "CAMELLIA-192-OFB",
    "CAMELLIA-256-CBC",
    "CAMELLIA-256-CFB",
    "CAMELLIA-256-CFB1",
    "CAMELLIA-256-CFB8",
    "CAMELLIA-256-CTR",
    "CAMELLIA-256-ECB",
    "CAMELLIA-256-OFB",
    "camellia128 => CAMELLIA-128-CBC",
    "camellia192 => CAMELLIA-192-CBC",
    "camellia256 => CAMELLIA-256-CBC",
    "ChaCha20",
    "ChaCha20-Poly1305",
    "DES-EDE",
    "DES-EDE-CBC",
    "DES-EDE-CFB",
    "des-ede-ecb => DES-EDE",
    "DES-EDE-OFB",
    "DES-EDE3",
    "DES-EDE3-CBC",
    "DES-EDE3-CFB",
    "DES-EDE3-CFB1",
    "DES-EDE3-CFB8",
    "des-ede3-ecb => DES-EDE3",
    "DES-EDE3-OFB",
    "des3 => DES-EDE3-CBC",
    "des3-wrap => id-smime-alg-CMS3DESwrap",
    "id-aes128-CCM",
    "id-aes128-GCM",
    "id-aes128-wrap",
    "id-aes128-wrap-pad",
    "id-aes192-CCM",
    "id-aes192-GCM",
    "id-aes192-wrap",
    "id-aes192-wrap-pad",
    "id-aes256-CCM",
    "id-aes256-GCM",
    "id-aes256-wrap",
    "id-aes256-wrap-pad",
    "id-smime-alg-CMS3DESwrap",
];

/// The `-cipher-algorithms` provided entries, in the oracle's order: each
/// cipher's object identifier, if it has one, then its names, as the oracle
/// prints them. Left out are those [`LEGACY_CIPHERS`] leaves out.
const PROVIDED_CIPHERS: &[&str] = &[
    "1.2.410.200046.1.1.12, ARIA-256-CBC, ARIA256",
    "2.16.840.1.101.3.4.1.22, AES-192-CBC, AES192",
    "2.16.840.1.101.3.4.1.4, AES-128-CFB",
    "1.2.410.200046.1.1.38, ARIA-192-CCM",
    "1.2.410.200046.1.1.1, ARIA-128-ECB",
    "DES-EDE3-CFB",
    "2.16.840.1.101.3.4.1.2, AES-128-CBC, AES128",
    "2.16.840.1.101.3.4.1.24, AES-192-CFB",
    "1.2.392.200011.61.1.1.1.2, CAMELLIA-128-CBC, CAMELLIA128",
    "1.2.392.200011.61.1.1.1.4, CAMELLIA-256-CBC, CAMELLIA256",
    "1.2.410.200046.1.1.35, ARIA-192-GCM",
    "2.16.840.1.101.3.4.1.42, AES-256-CBC, AES256",
    "2.16.840.1.101.3.4.1.28, AES-192-WRAP-PAD, AES192-WRAP-PAD, id-aes192-wrap-pad",
    "1.2.410.200046.1.1.36, ARIA-256-GCM",
    "1.3.111.2.1619.0.1.2, AES-256-XTS",
    "2.16.840.1.101.3.4.1.8, AES-128-WRAP-PAD, AES128-WRAP-PAD, id-aes128-wrap-pad",
    "1.2.840.113549.1.9.16.3.6, DES3-WRAP, id-smime-alg-CMS3DESwrap",
    "2.16.840.1.101.3.4.1.48, AES-256-WRAP-PAD, AES256-WRAP-PAD, id-aes256-wrap-pad",
    "2.16.840.1.101.3.4.1.25, AES-192-WRAP, AES192-WRAP, id-aes192-wrap",
    "2.16.840.1.101.3.4.1.41, AES-256-ECB",
    "0.3.4401.5.3.1.9.49, CAMELLIA-256-CTR",
    "1.2.410.200046.1.1.2, ARIA-128-CBC, ARIA128",
    "2.16.840.1.101.3.4.1.6, aes-128-gcm, id-aes128-GCM",
    "0.3.4401.5.3.1.9.41, CAMELLIA-256-ECB",
    "2.16.840.1.101.3.4.1.44, AES-256-CFB",
    "0.3.4401.5.3.1.9.4, CAMELLIA-128-CFB",
    "1.2.410.200046.1.1.39, ARIA-256-CCM",
    "1.2.410.200046.1.1.14, ARIA-256-OFB",
    "2.16.840.1.101.3.4.1.46, aes-256-gcm, id-aes256-GCM",
    "0.3.4401.5.3.1.9.9, CAMELLIA-128-CTR",
    "2.16.840.1.101.3.4.1.23, AES-192-OFB",
    "2.16.840.1.101.3.4.1.7, aes-128-ccm, id-aes128-CCM",
    "2.16.840.1.101.3.4.1.47, aes-256-ccm, id-aes256-CCM",
    "1.2.410.200046.1.1.7, ARIA-192-CBC, ARIA192",
    "2.16.840.1.101.3.4.1.45, AES-256-WRAP, AES256-WRAP, id-aes256-wrap",
    "1.2.410.200046.1.1.15, ARIA-256-CTR",
    "1.2.410.200046.1.1.3, ARIA-128-CFB",
    "1.2.410.200046.1.1.34, ARIA-128-GCM",
    "1.2.410.200046.1.1.6, ARIA-192-ECB",
    "2.16.840.1.101.3.4.1.26, aes-192-gcm, id-aes192-GCM",
    "0.3.4401.5.3.1.9.29, CAMELLIA-192-CTR",
    "0.3.4401.5.3.1.9.43, CAMELLIA-256-OFB",
    "1.2.410.200046.1.1.37, ARIA-128-CCM",
    "2.16.840.1.101.3.4.1.27, aes-192-ccm, id-aes192-CCM",
    "1.3.14.3.2.17, DES-EDE, DES-EDE-ECB",
    "1.2.410.200046.1.1.11, ARIA-256-ECB",
    "1.3.111.2.1619.0.1.1, AES-128-XTS",
    "2.16.840.1.101.3.4.1.5, AES-128-WRAP, AES128-WRAP, id-aes128-wrap",
    "2.16.840.1.101.3.4.1.3, AES-128-OFB",
    "0.3.4401.5.3.1.9.3, CAMELLIA-128-OFB",
    "0.3.4401.5.3.1.9.1, CAMELLIA-128-ECB",
    "1.2.840.113549.3.7, DES-EDE3-CBC, DES3",
    "0.3.4401.5.3.1.9.44, CAMELLIA-256-CFB",
    "1.2.410.200046.1.1.10, ARIA-192-CTR",
    "0.3.4401.5.3.1.9.23, CAMELLIA-192-OFB",
    "0.3.4401.5.3.1.9.24, CAMELLIA-192-CFB",
    "1.2.410.200046.1.1.9, ARIA-192-OFB",
    "1.2.410.200046.1.1.13, ARIA-256-CFB",
    "2.16.840.1.101.3.4.1.1, AES-128-ECB",
    "1.2.410.200046.1.1.8, ARIA-192-CFB",
    "2.16.840.1.101.3.4.1.43, AES-256-OFB",
    "1.2.410.200046.1.1.4, ARIA-128-OFB",
    "1.2.392.200011.61.1.1.1.3, CAMELLIA-192-CBC, CAMELLIA192",
    "0.3.4401.5.3.1.9.21, CAMELLIA-192-ECB",
    "1.2.410.200046.1.1.5, ARIA-128-CTR",
    "2.16.840.1.101.3.4.1.21, AES-192-ECB",
    "NULL",
    "AES-128-CBC-CTS",
    "AES-192-CBC-CTS",
    "AES-256-CBC-CTS",
    "AES-256-CFB1",
    "AES-192-CFB1",
    "AES-128-CFB1",
    "AES-256-CFB8",
    "AES-192-CFB8",
    "AES-128-CFB8",
    "AES-256-CTR",
    "AES-192-CTR",
    "AES-128-CTR",
    "AES-256-OCB",
    "AES-192-OCB",
    "AES-128-OCB",
    "AES-128-SIV",
    "AES-192-SIV",
    "AES-256-SIV",
    "AES-128-GCM-SIV",
    "AES-192-GCM-SIV",
    "AES-256-GCM-SIV",
    "AES-256-WRAP-INV, AES256-WRAP-INV",
    "AES-192-WRAP-INV, AES192-WRAP-INV",
    "AES-128-WRAP-INV, AES128-WRAP-INV",
    "AES-256-WRAP-PAD-INV, AES256-WRAP-PAD-INV",
    "AES-192-WRAP-PAD-INV, AES192-WRAP-PAD-INV",
    "AES-128-WRAP-PAD-INV, AES128-WRAP-PAD-INV",
    "AES-128-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "AES-256-CBC-HMAC-SHA256",
    "ARIA-256-CFB1",
    "ARIA-192-CFB1",
    "ARIA-128-CFB1",
    "ARIA-256-CFB8",
    "ARIA-192-CFB8",
    "ARIA-128-CFB8",
    "CAMELLIA-128-CBC-CTS",
    "CAMELLIA-192-CBC-CTS",
    "CAMELLIA-256-CBC-CTS",
    "CAMELLIA-256-CFB1",
    "CAMELLIA-192-CFB1",
    "CAMELLIA-128-CFB1",
    "CAMELLIA-256-CFB8",
    "CAMELLIA-192-CFB8",
    "CAMELLIA-128-CFB8",
    "DES-EDE3, DES-EDE3-ECB",
    "DES-EDE3-OFB",
    "DES-EDE3-CFB8",
    "DES-EDE3-CFB1",
    "DES-EDE-CBC",
    "DES-EDE-OFB",
    "DES-EDE-CFB",
    "ChaCha20",
    "ChaCha20-Poly1305",
];

/// The `-mac-algorithms` entries: every MAC the oracle lists, all of which
/// `mac` runs.
const MACS: &[&str] = &[
    "1.3.6.1.4.1.1722.12.2.1, BLAKE2BMAC",
    "1.3.6.1.4.1.1722.12.2.2, BLAKE2SMAC",
    "CMAC",
    "1.0.9797.3.4, GMAC",
    "HMAC",
    "2.16.840.1.101.3.4.2.19, KMAC-128, KMAC128",
    "2.16.840.1.101.3.4.2.20, KMAC-256, KMAC256",
    "SIPHASH",
    "POLY1305",
];

/// The `-kdf-algorithms` entries: every KDF the oracle lists, all of which
/// `kdf` runs.
const KDFS: &[&str] = &[
    "HKDF",
    "1.2.840.113549.1.9.16.3.28, HKDF-SHA256, id-alg-hkdf-with-sha256",
    "1.2.840.113549.1.9.16.3.29, HKDF-SHA384, id-alg-hkdf-with-sha384",
    "1.2.840.113549.1.9.16.3.30, HKDF-SHA512, id-alg-hkdf-with-sha512",
    "TLS13-KDF",
    "TLS1-PRF",
    "1.2.840.113549.1.5.12, PBKDF2",
    "PKCS12KDF",
    "IKEV2KDF",
    "SSKDF",
    "SNMPKDF",
    "SRTPKDF",
    "SSHKDF",
    "X942KDF-CONCAT, X963KDF",
    "KBKDF",
    "X942KDF, X942KDF-ASN1",
    "1.3.6.1.4.1.11591.4.11, id-scrypt, SCRYPT",
    "KRB5KDF",
    "HMAC-DRBG-KDF",
    "ARGON2I",
    "ARGON2D",
    "ARGON2ID",
];

/// The `-key-exchange-algorithms` entries: the agreements `pkeyutl
/// -derive` runs. Left out are the oracle's TLS1-PRF, HKDF and SCRYPT,
/// which oxi-ssl runs as KDFs (`kdf`) and not as key exchanges.
const KEY_EXCHANGES: &[&str] = &[
    "1.2.840.113549.1.3.1, DH, dhKeyAgreement",
    "1.3.101.110, X25519",
    "1.3.101.111, X448",
    "ECDH",
];

/// The `-kem-algorithms` entries: RSASVE (oxi-ssl-pkey), ML-KEM, and the
/// three hybrids TLS 1.3 runs (oxi-ssl-tls). Left out are DHKEM over EC,
/// X25519 and X448 (tier 4, with HPKE), X448MLKEM1024, which oxi-ssl-tls
/// does not run, and the SM2 hybrid (tier 4).
const KEMS: &[&str] = &[
    "1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption",
    "2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512",
    "2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768",
    "2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024",
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
];

/// The `-signature-algorithms` entries: RSA, EdDSA and its prehash and
/// context forms, ECDSA, ML-DSA and SLH-DSA, and RSA and ECDSA under each
/// digest. Left out are DSA and SM2, which oxi-ssl does not implement, and
/// the MACs the oracle also lists as signatures (HMAC, SipHash, Poly1305,
/// CMAC), which oxi-ssl runs only as MACs.
const SIGNATURES: &[&str] = &[
    "1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption",
    "1.3.101.112, ED25519",
    "1.3.101.113, ED448",
    "1.3.36.3.3.1.2, ripemd160WithRSA, RSA-RIPEMD160",
    "1.2.840.113549.1.1.5, RSA-SHA-1, RSA-SHA1, sha1WithRSAEncryption",
    "1.2.840.113549.1.1.14, RSA-SHA2-224, RSA-SHA224, sha224WithRSAEncryption",
    "1.2.840.113549.1.1.11, RSA-SHA2-256, RSA-SHA256, sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12, RSA-SHA2-384, RSA-SHA384, sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13, RSA-SHA2-512, RSA-SHA512, sha512WithRSAEncryption",
    "1.2.840.113549.1.1.15, RSA-SHA2-512/224, RSA-SHA512-224, sha512-224WithRSAEncryption",
    "1.2.840.113549.1.1.16, RSA-SHA2-512/256, RSA-SHA512-256, sha512-256WithRSAEncryption",
    "2.16.840.1.101.3.4.3.13, id-rsassa-pkcs1-v1_5-with-sha3-224, RSA-SHA3-224",
    "2.16.840.1.101.3.4.3.14, id-rsassa-pkcs1-v1_5-with-sha3-256, RSA-SHA3-256",
    "2.16.840.1.101.3.4.3.15, id-rsassa-pkcs1-v1_5-with-sha3-384, RSA-SHA3-384",
    "2.16.840.1.101.3.4.3.16, id-rsassa-pkcs1-v1_5-with-sha3-512, RSA-SHA3-512",
    "ED25519ph",
    "ED25519ctx",
    "ED448ph",
    "ECDSA",
    "1.2.840.10045.4.1, ECDSA-SHA-1, ECDSA-SHA1, ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1, ECDSA-SHA2-224, ECDSA-SHA224, ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2, ECDSA-SHA2-256, ECDSA-SHA256, ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3, ECDSA-SHA2-384, ECDSA-SHA384, ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4, ECDSA-SHA2-512, ECDSA-SHA512, ecdsa-with-SHA512",
    "2.16.840.1.101.3.4.3.9, ECDSA-SHA3-224, ecdsa_with_SHA3-224, id-ecdsa-with-sha3-224",
    "2.16.840.1.101.3.4.3.10, ECDSA-SHA3-256, ecdsa_with_SHA3-256, id-ecdsa-with-sha3-256",
    "2.16.840.1.101.3.4.3.11, ECDSA-SHA3-384, ecdsa_with_SHA3-384, id-ecdsa-with-sha3-384",
    "2.16.840.1.101.3.4.3.12, ECDSA-SHA3-512, ecdsa_with_SHA3-512, id-ecdsa-with-sha3-512",
    "2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44",
    "2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65",
    "2.16.840.1.101.3.4.3.19, id-ml-dsa-87, ML-DSA-87, MLDSA87",
    "2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21, id-slh-dsa-sha2-128f, SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22, id-slh-dsa-sha2-192s, SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23, id-slh-dsa-sha2-192f, SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24, id-slh-dsa-sha2-256s, SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25, id-slh-dsa-sha2-256f, SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26, id-slh-dsa-shake-128s, SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27, id-slh-dsa-shake-128f, SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28, id-slh-dsa-shake-192s, SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29, id-slh-dsa-shake-192f, SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30, id-slh-dsa-shake-256s, SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31, id-slh-dsa-shake-256f, SLH-DSA-SHAKE-256f",
];

/// The `-asymcipher-algorithms` entries: RSA, whose PKCS #1 v1.5 and OAEP
/// encryption `pkeyutl` runs. Left out is SM2 (tier 4).
const ASYMMETRIC: &[&str] = &["1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption"];

/// The `-tls-signature-algorithms` entries, in the oracle's order: the
/// schemes oxi-ssl-tls signs and verifies handshakes with, in TLS 1.3 or
/// TLS 1.2. Left out are ECDSA and RSA under SHA-224 and SHA-1, which it
/// does not run, the brainpool schemes, which ADR 0012 places after 1.0
/// with the other curves, DSA, which it places out, and SM2 (tier 4).
const TLS_SIGNATURES: &[SignatureScheme] = &[
    SignatureScheme::EcdsaSecp256r1Sha256,
    SignatureScheme::EcdsaSecp384r1Sha384,
    SignatureScheme::EcdsaSecp521r1Sha512,
    SignatureScheme::Ed25519,
    SignatureScheme::Ed448,
    SignatureScheme::RsaPssRsaeSha256,
    SignatureScheme::RsaPssRsaeSha384,
    SignatureScheme::RsaPssRsaeSha512,
    SignatureScheme::RsaPssPssSha256,
    SignatureScheme::RsaPssPssSha384,
    SignatureScheme::RsaPssPssSha512,
    SignatureScheme::RsaPkcs1Sha256,
    SignatureScheme::RsaPkcs1Sha384,
    SignatureScheme::RsaPkcs1Sha512,
    SignatureScheme::MlDsa44,
    SignatureScheme::MlDsa65,
    SignatureScheme::MlDsa87,
    SignatureScheme::SlhDsaSha2_128s,
    SignatureScheme::SlhDsaSha2_128f,
    SignatureScheme::SlhDsaSha2_192s,
    SignatureScheme::SlhDsaSha2_192f,
    SignatureScheme::SlhDsaSha2_256s,
    SignatureScheme::SlhDsaSha2_256f,
    SignatureScheme::SlhDsaShake128s,
    SignatureScheme::SlhDsaShake128f,
    SignatureScheme::SlhDsaShake192s,
    SignatureScheme::SlhDsaShake192f,
    SignatureScheme::SlhDsaShake256s,
    SignatureScheme::SlhDsaShake256f,
];

/// Runs `list`.
///
/// The oracle reads its command line one option at a time, loading
/// providers and printing each `-options` listing as it goes, so both
/// happen before an error later in the line; the tables follow once the
/// line has been read, in a fixed order.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let mut providers = Providers::default();
    let mut parser = SPEC.parser(args);
    let mut opts = Vec::new();
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt, value),
            Ok(Token::Unlisted(name)) => {
                let error = ParseError::Unknown(name.to_vec());
                return usage_error(SPEC.command, &SPEC, &error, io);
            }
            Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
        };
        let given = value.unwrap_or_default();
        if let Err(code) = providers.take(SPEC.command, opt.name, given, io) {
            return code;
        }
        if opt.name == "options"
            && let Err(code) = command_options(given, io)
        {
            return code;
        }
        opts.push((opt.name, value));
    }
    let parsed = Parsed {
        opts,
        params: parser.params(),
    };
    if let Some(extra) = parsed.params.first() {
        let error = ParseError::Extra(extra.to_vec());
        return usage_error(SPEC.command, &SPEC, &error, io);
    }
    if parsed.opts.is_empty() {
        return usage_error(SPEC.command, &SPEC, &ParseError::Incomplete, io);
    }
    let out = tables(&parsed).join("\n");
    match Output::Stdout.write_all(out.as_bytes(), io.stdout) {
        Ok(()) => 0,
        Err(error) => Output::Stdout.failed("list", &error, io.stderr),
    }
}

/// The tables `parsed` asks for, in the oracle's order whatever the order
/// of the flags; the oracle puts a blank line between them.
fn tables(parsed: &Parsed<'_>) -> Vec<String> {
    let one_column = parsed.flag("1");
    let verbose = parsed.flag("verbose");
    // A name that is not UTF-8 names no algorithm, so it selects nothing.
    let select = parsed.value("select").map(String::from_utf8_lossy);
    let select = select.as_deref();
    let mut sections = Vec::new();
    if parsed.flag("commands") || parsed.flag("standard-commands") {
        sections.push(columns(STANDARD.iter().map(|c| c.name), one_column));
    }
    if parsed.flag("all-algorithms") {
        sections.push(all_algorithms(select, verbose));
    }
    if parsed.flag("digest-commands") {
        sections.push(columns(DIGEST_COMMANDS.iter().copied(), one_column));
    }
    if parsed.flag("digest-algorithms") {
        sections.push(digest_algorithms(select, ""));
    }
    if parsed.flag("kdf-algorithms") {
        sections.push(format!(
            "Provided KDFs and PDFs:\n{}",
            described(KDFS, select, verbose.then_some(super::kdf::settable))
        ));
    }
    if parsed.flag("mac-algorithms") {
        sections.push(format!(
            "Provided MACs:\n{}",
            described(MACS, select, verbose.then_some(super::mac::settable))
        ));
    }
    if parsed.flag("cipher-commands") {
        sections.push(columns(cipher_commands(), one_column));
    }
    if parsed.flag("cipher-algorithms") {
        sections.push(cipher_algorithms(select, ""));
    }
    if parsed.flag("asymcipher-algorithms") {
        sections.push(or_none(entries(ASYMMETRIC, select)));
    }
    if parsed.flag("tls-signature-algorithms") {
        sections.push(tls_signatures());
    }
    for (flag, table) in [
        ("signature-algorithms", SIGNATURES),
        ("key-exchange-algorithms", KEY_EXCHANGES),
        ("kem-algorithms", KEMS),
    ] {
        if parsed.flag(flag) {
            sections.push(or_none(entries(table, select)));
        }
    }
    let all_groups = parsed.flag("all-tls-groups");
    if all_groups || parsed.flag("tls-groups") {
        // The last of -tls1_2 and -tls1_3 picks the version; TLS 1.3 by
        // default.
        let tls12 = parsed
            .opts
            .iter()
            .rev()
            .find(|(name, _)| matches!(*name, "tls1_2" | "tls1_3"))
            .is_some_and(|(name, _)| *name == "tls1_2");
        sections.push(tls_groups(tls12, all_groups));
    }
    if parsed.flag("public-key-algorithms") {
        sections.push(format!(
            "Provided:\n Key Managers:\n{}",
            key_managers(select, false)
        ));
    }
    if parsed.flag("objects") {
        sections.push(object_lines());
    }
    sections
}

/// What `-options NAME` prints, at once: the options of the standard
/// command NAME, one to a line with the letter for the kind of value it
/// takes, then `- -`; `enc`'s for a cipher command; nothing for a digest
/// command; and for any other name the oracle's line on stderr, which
/// stops nothing.
fn command_options(name: &[u8], io: &mut Io<'_>) -> Result<(), u8> {
    let spec = if CIPHER_COMMANDS.iter().any(|known| known.as_bytes() == name) {
        STANDARD.iter().find(|command| command.name == "enc")
    } else {
        STANDARD
            .iter()
            .find(|command| command.name.as_bytes() == name)
    }
    .map(|command| command.spec);
    match spec {
        Some(spec) => Output::Stdout
            .write_all(option_lines(spec).as_bytes(), io.stdout)
            .map_err(|error| Output::Stdout.failed("list", &error, io.stderr)),
        None if DIGEST_COMMANDS.iter().any(|known| known.as_bytes() == name) => Ok(()),
        None => {
            say!(
                io.stderr,
                "Invalid command '",
                name,
                "'; type \"help\" for a list."
            );
            Ok(())
        }
    }
}

/// `spec`'s options, one to a line as `-options` lists them: each name
/// with the letter for its value, then `- -`. The lone `-` of a table that
/// takes any digest or cipher name as an option is not listed.
fn option_lines(spec: &Spec) -> String {
    let mut out = String::new();
    for entry in spec.entries {
        if let Entry::Opt(opt) = entry
            && !opt.name.is_empty()
        {
            out.push_str(&format!("{} {}\n", opt.name, value_letter(opt)));
        }
    }
    out.push_str("- -\n");
    out
}

/// The letter `-options` prints for the value `opt` takes. `parm` stands
/// for two kinds: `asn1parse -inform`'s format, and the `-cert...` that
/// ends `cms`'s options and takes the rest of the line, whose name ends in
/// `...`.
fn value_letter(opt: &Opt) -> char {
    match opt.value {
        Value::None => '-',
        Value::Str => 's',
        Value::InFile => '<',
        Value::OutFile => '>',
        Value::Format => 'f',
        Value::PemDer => 'F',
        Value::Positive => 'p',
        Value::Int => 'n',
        Value::NonNegative => 'N',
        Value::IntMax => 'M',
        Value::ULong => 'u',
        Value::Dir => '/',
        Value::Uri => ':',
        Value::MailFormat => 'c',
        Value::Parm if opt.name.ends_with("...") => '.',
        Value::Parm => 'A',
    }
}

/// The cipher commands `enc` runs, as `-cipher-commands` lists them: those
/// `help` lists but `base64`, which names no cipher.
fn cipher_commands() -> impl Iterator<Item = &'static str> {
    CIPHER_COMMANDS
        .iter()
        .copied()
        .filter(|name| *name != "base64")
}

/// The TLS signature schemes, joined by colons on one line.
fn tls_signatures() -> String {
    let names: Vec<&str> = TLS_SIGNATURES.iter().map(|scheme| scheme.name()).collect();
    format!("{}\n", names.join(":"))
}

/// `-all-algorithms`: each algorithm table under its heading, with a blank
/// line after each. The oracle's last three, the encoders, decoders and
/// store loaders, describe its provider machinery and are left out
/// (ADR 0012).
fn all_algorithms(select: Option<&str>, verbose: bool) -> String {
    let kdf = verbose.then_some(super::kdf::settable as Describe);
    let mac = verbose.then_some(super::mac::settable as Describe);
    // Each table ends in a newline, so joining them on one more puts a
    // blank line between them.
    [
        format!("Digests:\n{}", digest_algorithms(select, " ")),
        format!("Symmetric Ciphers:\n{}", cipher_algorithms(select, " ")),
        format!("Provided KDFs and PDFs:\n{}", described(KDFS, select, kdf)),
        format!("Provided MACs:\n{}", described(MACS, select, mac)),
        format!(
            "Provided Asymmetric Encryption:\n{}",
            or_none(entries(ASYMMETRIC, select))
        ),
        format!(
            "Provided Key Exchange:\n{}",
            or_none(entries(KEY_EXCHANGES, select))
        ),
        format!(
            "Provided Signatures:\n{}",
            or_none(entries(SIGNATURES, select))
        ),
        format!(
            "Provided Key encapsulation:\n{}",
            or_none(entries(KEMS, select))
        ),
        format!("Provided Key managers:\n{}", key_managers(select, true)),
    ]
    .join("\n")
}

/// Every object oxi-ssl knows by name, in the oracle's order: `SHORT =
/// LONG, OID`, or `SHORT = OID` when the two names are one, and `# None-OID
/// object: SHORT, LONG` for an object without an identifier. A name that
/// is only another name for an object listed under its own, as
/// `identified-organization` is for 1.3 (`ORG`), prints alone.
fn object_lines() -> String {
    let mut out = String::new();
    for &listed in &objects::OBJECTS {
        match listed {
            Listed::Oid(name) => {
                let Some(oid) = object_by_name(name) else {
                    continue;
                };
                let Some((short, long)) = object_name(&oid) else {
                    continue;
                };
                if short != name && long != name {
                    out.push_str(&format!("{name} = {oid}\n"));
                } else if short == long {
                    out.push_str(&format!("{short} = {oid}\n"));
                } else {
                    out.push_str(&format!("{short} = {long}, {oid}\n"));
                }
            }
            Listed::Bare(short) => {
                if let Some(long) = super::objects::long_name_without_oid(short) {
                    out.push_str(&format!("# None-OID object: {short}, {long}\n"));
                }
            }
        }
    }
    out
}

/// The `Provided:` section, its heading after `indent`, holding only the
/// digest `select` names when it is given. Names and object identifiers
/// match without regard to case.
fn digest_algorithms(select: Option<&str>, indent: &str) -> String {
    let selected = select.map(MessageDigest::from_name);
    let mut out = format!("{indent}Provided:\n");
    for (algorithm, names) in PROVIDED {
        if selected.is_none_or(|selected| selected == Some(*algorithm)) {
            if names.contains(", ") {
                out.push_str(&format!("  {{ {names} }} @ default\n"));
            } else {
                out.push_str(&format!("  {names} @ default\n"));
            }
        }
    }
    out
}

/// The `Legacy:` and `Provided:` sections of the ciphers `enc` runs, their
/// headings after `indent`. A selection keeps a legacy entry it names by
/// the entry's own name, never an alias, and a provided entry it names by
/// any of its names or its identifier, without regard to case.
fn cipher_algorithms(select: Option<&str>, indent: &str) -> String {
    let mut out = format!("{indent}Legacy:\n");
    for entry in LEGACY_CIPHERS {
        if select.is_none_or(|name| name.eq_ignore_ascii_case(entry)) {
            out.push_str(&format!("  {entry}\n"));
        }
    }
    out.push_str(&format!("{indent}Provided:\n"));
    out.push_str(&entries(PROVIDED_CIPHERS, select));
    out
}

/// One `  { ids } @ default` line for each entry of `table` that `select`
/// names by any of its ids, without regard to case, or for each entry
/// without `select`. The oracle braces a list of several ids and prints a
/// lone one bare.
fn entries(table: &[&str], select: Option<&str>) -> String {
    described(table, select, None)
}

/// Finds the parameters an algorithm takes by any of its names.
type Describe = fn(&[u8]) -> Option<&'static [Settable]>;

/// [`entries`], each followed under `-verbose` by the parameters
/// `describe` finds for it, as the oracle lists the settable ones. The
/// oracle also lists the parameters an algorithm can be asked for, which
/// oxi-ssl has no interface for.
fn described(table: &[&str], select: Option<&str>, describe: Option<Describe>) -> String {
    let mut out = String::new();
    for ids in table.iter().filter(|ids| {
        select.is_none_or(|name| ids.split(", ").any(|id| id.eq_ignore_ascii_case(name)))
    }) {
        if ids.contains(", ") {
            out.push_str(&format!("  {{ {ids} }} @ default\n"));
        } else {
            out.push_str(&format!("  {ids} @ default\n"));
        }
        let settable = describe.and_then(|find| ids.split(", ").find_map(|id| find(id.as_bytes())));
        if let Some(settable) = settable {
            out.push_str("    settable operation parameters:\n");
            for (name, kind) in settable {
                out.push_str(&format!("      {name}: {}\n", kind_text(*kind)));
            }
        }
    }
    out
}

/// How the oracle describes a parameter of `kind`.
fn kind_text(kind: Kind) -> String {
    match kind {
        Kind::Octets => "octet string (arbitrary size)".to_string(),
        Kind::Text => "UTF8 encoded string (arbitrary size)".to_string(),
        Kind::Unsigned(bits) => format!("unsigned integer (max {} bytes large)", bits / 8),
        Kind::Signed(bits) => format!("integer (max {} bytes large)", bits / 8),
    }
}

/// The TLS groups oxi-ssl-tls runs, joined by colons on one line, in the
/// oracle's order: those of TLS 1.3, or with `tls12` those of TLS 1.2,
/// whose ECDHE and DHE suites take the ECDHE and FFDHE groups. With
/// `aliases`, each NIST curve's `P-` name follows it. The oracle also
/// lists the brainpool and SM2 groups, which oxi-ssl-tls does not run.
fn tls_groups(tls12: bool, aliases: bool) -> String {
    let mut names = Vec::new();
    for group in NamedGroup::ALL {
        let runs = if tls12 {
            matches!(group.kind(), GroupKind::Ecdhe(_) | GroupKind::Ffdhe(_))
        } else {
            group.is_supported()
        };
        if !runs {
            continue;
        }
        names.push(group.name());
        if aliases {
            names.extend(match group {
                NamedGroup::Secp256r1 => Some("P-256"),
                NamedGroup::Secp384r1 => Some("P-384"),
                NamedGroup::Secp521r1 => Some("P-521"),
                _ => None,
            });
        }
    }
    format!("{}\n", names.join(":"))
}

/// Whether `row` is the algorithm `select` names, or there is no `select`.
fn selected(row: &KeyType, select: Option<&str>) -> bool {
    select.is_none_or(|name| {
        KeyType::find(name).is_some_and(|found| found.algorithm == row.algorithm)
    })
}

/// The lines of a list, or ` -` for a list with none, as the oracle
/// prints a selection that matches nothing.
fn or_none(lines: String) -> String {
    if lines.is_empty() {
        " -\n".to_string()
    } else {
        lines
    }
}

/// The key managers' entries: one for each key type, in the order
/// `-public-key-algorithms` prints them, or with `registered` in the order
/// `-all-algorithms` does, where the ML-KEM sets come last.
fn key_managers(select: Option<&str>, registered: bool) -> String {
    let kem = |row: &&KeyType| matches!(row.algorithm, KeyAlgorithm::MlKem(_));
    let rows: Vec<&KeyType> = if registered {
        KEY_TYPES
            .iter()
            .filter(|row| !kem(row))
            .chain(KEY_TYPES.iter().filter(kem))
            .collect()
    } else {
        KEY_TYPES.iter().collect()
    };
    let mut out = String::new();
    for row in rows.into_iter().filter(|row| selected(row, select)) {
        out.push_str(&format!(
            "  Name: OpenSSL {} implementation\n    Type: Provider Algorithm\n    IDs: {{ {} }} @ default\n",
            row.manager(),
            row.ids
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use oxi_ssl::hash::{Algorithm, MessageDigest};
    use oxi_ssl::tls::NamedGroup;

    use oxi_ssl::tls::SignatureScheme;

    use super::{
        KDFS, KEMS, KEY_EXCHANGES, LEGACY_CIPHERS, MACS, PROVIDED, PROVIDED_CIPHERS, SIGNATURES,
        TLS_SIGNATURES, objects,
    };
    use crate::commands::testing::run;
    use crate::commands::{DIGEST_COMMANDS, STANDARD};
    use crate::keys::table::{KeyType, Operation};

    /// The provided ciphers `enc` does not run, which oxi-ssl-symm implements,
    /// by the first name of each entry, in the table's order: the AEADs (GCM,
    /// CCM, OCB, SIV, GCM-SIV, ChaCha20-Poly1305) and XTS.
    const LIBRARY_CIPHERS: &[&str] = &[
        "ARIA-192-CCM",
        "ARIA-192-GCM",
        "ARIA-256-GCM",
        "AES-256-XTS",
        "aes-128-gcm",
        "ARIA-256-CCM",
        "aes-256-gcm",
        "aes-128-ccm",
        "aes-256-ccm",
        "ARIA-128-GCM",
        "aes-192-gcm",
        "ARIA-128-CCM",
        "aes-192-ccm",
        "AES-128-XTS",
        "AES-256-OCB",
        "AES-192-OCB",
        "AES-128-OCB",
        "AES-128-SIV",
        "AES-192-SIV",
        "AES-256-SIV",
        "AES-128-GCM-SIV",
        "AES-192-GCM-SIV",
        "AES-256-GCM-SIV",
        "ChaCha20-Poly1305",
    ];

    #[test]
    fn every_name_in_the_table_names_its_digest() {
        let wrong: Vec<&str> = PROVIDED
            .iter()
            .flat_map(|(algorithm, names)| {
                names
                    .split(", ")
                    .filter(move |name| MessageDigest::from_name(name) != Some(*algorithm))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn the_table_holds_every_digest_once() {
        let mut listed: Vec<&str> = PROVIDED.iter().map(|(a, _)| a.name()).collect();
        listed.sort_unstable();
        let mut all: Vec<&str> = MessageDigest::all().map(MessageDigest::name).collect();
        all.sort_unstable();
        assert_eq!(listed, all);
    }

    #[test]
    fn select_keeps_one_digest_by_any_of_its_names() {
        let (code, out, _) = run(&["list", "-digest-algorithms", "-select", "sha256"], b"");
        let by_oid = run(
            &[
                "list",
                "-select",
                "2.16.840.1.101.3.4.2.1",
                "-digest-algorithms",
            ],
            b"",
        );
        assert_eq!(
            (code, out.as_str(), by_oid.1.as_str()),
            (
                0,
                "Provided:\n  { 2.16.840.1.101.3.4.2.1, SHA-256, SHA2-256, SHA256 } @ default\n",
                out.as_str()
            )
        );
    }

    #[test]
    fn commands_come_before_digest_commands_whatever_the_order() {
        let (_, out, _) = run(&["list", "-1", "-digest-commands", "-commands"], b"");
        assert!(
            out.starts_with(
                "asn1parse\nciphers\ncms\ncrl\ncrl2pkcs7\ndgst\ndhparam\nec\necparam\nenc\ngenpkey\ngenrsa\nhelp\nkdf\nlist\nmac\nocsp\npasswd\npkcs12\npkcs7\npkcs8\npkey\npkeyparam\npkeyutl\nprime\nrand\nrehash\nreq\nrsa\ns_client\ns_server\nsess_id\nsmime\nverify\nversion\nx509\n\nblake2b512\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn kem_algorithms_list_rsasve_ml_kem_and_the_hybrids() {
        let (code, out, _) = run(&["list", "-kem-algorithms"], b"");
        let firsts: Vec<&str> = out
            .lines()
            .map(|line| {
                line.trim_start_matches("  { ")
                    .trim_start_matches("  ")
                    .split([',', ' '])
                    .next()
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(
            (code, firsts),
            (
                0,
                vec![
                    "1.2.840.113549.1.1.1",
                    "2.16.840.1.101.3.4.4.1",
                    "2.16.840.1.101.3.4.4.2",
                    "2.16.840.1.101.3.4.4.3",
                    "X25519MLKEM768",
                    "SecP256r1MLKEM768",
                    "SecP384r1MLKEM1024"
                ]
            )
        );
    }

    /// Each KEM entry is a key type `pkeyutl -encap` takes, RSA, whose
    /// RSASVE oxi-ssl-pkey implements, or a hybrid group TLS 1.3 runs.
    #[test]
    fn every_kem_is_one_oxi_ssl_runs() {
        for ids in KEMS {
            let runs = ids.split(", ").any(|id| {
                KeyType::find(id).is_some_and(|row| row.can(Operation::Kem))
                    || id == "RSA"
                    || NamedGroup::from_name(id).is_some_and(NamedGroup::is_supported)
            });
            assert!(runs, "{ids}");
        }
    }

    /// Each key exchange is a key type `pkeyutl -derive` takes; ECDH is
    /// the EC key's.
    #[test]
    fn every_key_exchange_is_one_pkeyutl_derives() {
        for ids in KEY_EXCHANGES {
            let derives = ids.split(", ").any(|id| {
                let id = if id == "ECDH" { "EC" } else { id };
                KeyType::find(id).is_some_and(|row| row.can(Operation::Derive))
            });
            assert!(derives, "{ids}");
        }
        assert_eq!(KEY_EXCHANGES.len(), 4);
    }

    /// Each signature entry is a key type that signs, a prehash or context
    /// form of EdDSA, or RSA or ECDSA under a digest oxi-ssl-hash has.
    #[test]
    fn every_signature_is_one_oxi_ssl_signs() {
        for ids in SIGNATURES {
            let signs = ids.split(", ").any(|id| {
                let composite = ["RSA-", "ECDSA-"].iter().any(|key| {
                    id.strip_prefix(key)
                        .is_some_and(|digest| Algorithm::from_name(digest).is_some())
                });
                composite
                    || KeyType::find(id).is_some_and(|row| row.can(Operation::Sign))
                    || ["ECDSA", "ED25519ph", "ED25519ctx", "ED448ph"].contains(&id)
            });
            assert!(signs, "{ids}");
        }
        assert_eq!(SIGNATURES.len(), 43);
    }

    #[test]
    fn every_mac_and_kdf_is_one_the_commands_run() {
        for ids in MACS {
            for id in ids.split(", ") {
                let (_, _, err) = run(&["mac", id], b"");
                assert!(!err.starts_with("Invalid MAC name"), "{id}: {err}");
            }
        }
        for ids in KDFS {
            for id in ids.split(", ") {
                let (_, _, err) = run(&["kdf", "-keylen", "4", id], b"");
                assert!(!err.starts_with("Invalid KDF name"), "{id}: {err}");
            }
        }
        assert_eq!((MACS.len(), KDFS.len()), (9, 22));
    }

    #[test]
    fn mac_and_kdf_tables_have_their_headers_even_when_nothing_is_selected() {
        let (_, out, _) = run(
            &[
                "list",
                "-mac-algorithms",
                "-kdf-algorithms",
                "-select",
                "bogus",
            ],
            b"",
        );
        assert_eq!(out, "Provided KDFs and PDFs:\n\nProvided MACs:\n");
    }

    #[test]
    fn tls_groups_are_those_the_tls_library_runs_in_each_version() {
        let groups = |args: &[&str]| {
            let mut line = vec!["list"];
            line.extend_from_slice(args);
            run(&line, b"").1
        };
        let tls13 = "secp256r1:secp384r1:secp521r1:x25519:x448:\
                     ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192:MLKEM512:MLKEM768:MLKEM1024:\
                     SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024\n";
        let tls12 = "secp256r1:secp384r1:secp521r1:x25519:x448:\
                     ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192\n";
        assert_eq!(groups(&["-tls-groups"]), tls13);
        assert_eq!(groups(&["-tls-groups", "-tls1_2", "-tls1_3"]), tls13);
        assert_eq!(groups(&["-tls1_3", "-tls-groups", "-tls1_2"]), tls12);
        assert_eq!(
            groups(&["-all-tls-groups", "-tls-groups", "-select", "x"]),
            tls13.replacen(
                "secp256r1:secp384r1:secp521r1",
                "secp256r1:P-256:secp384r1:P-384:secp521r1:P-521",
                1
            )
        );
        assert_eq!(groups(&["-tls1_2"]), "");
    }

    #[test]
    fn sections_come_in_the_oracles_order_whatever_the_flags_order() {
        let (_, out, _) = run(
            &[
                "list",
                "-tls-groups",
                "-kem-algorithms",
                "-key-exchange-algorithms",
                "-mac-algorithms",
                "-kdf-algorithms",
                "-select",
                "X25519",
            ],
            b"",
        );
        let sections: Vec<&str> = out.split("\n\n").collect();
        assert_eq!(
            sections[..4],
            [
                "Provided KDFs and PDFs:",
                "Provided MACs:",
                "  { 1.3.101.110, X25519 } @ default",
                " -"
            ]
        );
    }

    #[test]
    fn key_managers_select_by_any_name() {
        let (_, out, _) = run(
            &["list", "-public-key-algorithms", "-select", "mlkem768"],
            b"",
        );
        assert_eq!(
            out,
            "Provided:\n Key Managers:\n  Name: OpenSSL ML-KEM-768 implementation\n    \
             Type: Provider Algorithm\n    \
             IDs: { 2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768 } @ default\n"
        );
    }

    #[test]
    fn a_selection_that_matches_nothing_prints_a_dash() {
        let (_, out, _) = run(&["list", "-kem-algorithms", "-select", "ML-DSA-44"], b"");
        assert_eq!(out, " -\n");
    }

    #[test]
    fn a_blank_line_separates_sections() {
        let (_, out, _) = run(
            &[
                "list",
                "-kem-algorithms",
                "-signature-algorithms",
                "-select",
                "ML-KEM-512",
            ],
            b"",
        );
        assert_eq!(
            out,
            " -\n\n  { 2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512 } @ default\n"
        );
    }

    #[test]
    fn signature_algorithms_start_with_rsa_then_eddsa_then_rsa_by_digest() {
        let (_, out, _) = run(&["list", "-signature-algorithms"], b"");
        let first: Vec<&str> = out.lines().take(4).collect();
        assert_eq!(
            first,
            [
                "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default",
                "  { 1.3.101.112, ED25519 } @ default",
                "  { 1.3.101.113, ED448 } @ default",
                "  { 1.3.36.3.3.1.2, ripemd160WithRSA, RSA-RIPEMD160 } @ default"
            ]
        );
    }

    /// Each cipher `enc` runs has one provided entry, which names it; each
    /// stitched name has one entry of its own; every other provided entry
    /// names a cipher of [`LIBRARY_CIPHERS`], which `enc` does not run; and
    /// each name in the legacy entries finds one of the three.
    #[test]
    fn cipher_entries_name_the_ciphers_enc_and_the_library_run() {
        use crate::commands::enc::cipher::{CIPHERS, Lookup};
        use crate::commands::mac::STITCHED;
        let enc = |name: &str| matches!(Lookup::find(name.as_bytes()), Lookup::Cipher(_));
        let stitched = |name: &str| STITCHED.iter().any(|(known, _)| *known == name);
        for cipher in CIPHERS {
            let entries = PROVIDED_CIPHERS
                .iter()
                .filter(|ids| ids.split(", ").any(|id| cipher.names.contains(&id)))
                .count();
            assert_eq!(entries, 1, "{}", cipher.name);
        }
        for (name, _) in STITCHED {
            assert_eq!(
                PROVIDED_CIPHERS.iter().filter(|ids| **ids == name).count(),
                1
            );
        }
        let library: Vec<&str> = PROVIDED_CIPHERS
            .iter()
            .filter(|ids| !ids.split(", ").any(enc) && !stitched(ids))
            .map(|ids| {
                ids.split(", ")
                    .find(|id| !id.starts_with(|c: char| c.is_ascii_digit()))
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(library, LIBRARY_CIPHERS);
        assert_eq!(
            PROVIDED_CIPHERS.len(),
            CIPHERS.len() + LIBRARY_CIPHERS.len() + STITCHED.len()
        );
        for name in LEGACY_CIPHERS.iter().flat_map(|entry| entry.split(" => ")) {
            let in_library = PROVIDED_CIPHERS.iter().any(|ids| {
                ids.split(", ").any(|id| id.eq_ignore_ascii_case(name)) && !ids.split(", ").any(enc)
            });
            assert!(enc(name) || in_library || stitched(name), "{name}");
        }
    }

    #[test]
    fn cipher_selection_keeps_legacy_names_but_not_aliases() {
        let section = |select: &str| run(&["list", "-cipher-algorithms", "-select", select], b"").1;
        assert_eq!(
            section("des-ede3"),
            "Legacy:\n  DES-EDE3\nProvided:\n  { DES-EDE3, DES-EDE3-ECB } @ default\n"
        );
        assert_eq!(
            section("des3"),
            "Legacy:\nProvided:\n  { 1.2.840.113549.3.7, DES-EDE3-CBC, DES3 } @ default\n"
        );
        assert_eq!(section("bogus"), "Legacy:\nProvided:\n");
    }

    #[test]
    fn no_option_prints_only_the_hint() {
        let (code, _, err) = run(&["list", "--"], b"");
        assert_eq!((code, err.as_str()), (1, "list: Use -help for summary.\n"));
    }

    #[test]
    fn a_parameter_is_extra_even_with_no_option() {
        let (code, _, err) = run(&["list", "--", "x"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "list: Extra option: \"x\"\nlist: Use -help for summary.\n"
            )
        );
    }

    #[test]
    fn options_lists_each_option_with_the_letter_for_its_value() {
        let (code, out, err) = run(&["list", "-options", "rand"], b"");
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (
                0,
                "help -\nout >\nbase64 -\nhex -\nn -\nrand s\nwriterand >\n\
                 provider-path s\nprovider s\nprovparam s\npropquery s\n- -\n",
                ""
            )
        );
    }

    /// Every standard command's options, as `-help` shows them: each name
    /// `-help` prints, once, and nothing else.
    #[test]
    fn options_name_every_option_help_shows() {
        for command in STANDARD {
            let (_, out, _) = run(&["list", "-options", command.name], b"");
            let listed: Vec<&str> = out
                .lines()
                .map(|line| line.rsplit_once(' ').map_or(line, |(name, _)| name))
                .collect();
            let help = command.spec.help();
            let mut shown: Vec<&str> = help
                .lines()
                .filter_map(|line| line.strip_prefix(" -"))
                .map(|line| line.split(' ').next().unwrap_or_default())
                .filter(|name| *name != "*")
                .collect();
            shown.push("-");
            assert_eq!(listed, shown, "{}", command.name);
        }
    }

    /// The letters for the kinds of value no recorded case shows: `ocsp`'s
    /// listing differs from 4.1.1's by the options it leaves out.
    #[test]
    fn options_show_ocsps_unsigned_long() {
        let (_, out, _) = run(&["list", "-options", "ocsp"], b"");
        for line in [
            "validity_period u\n",
            "CApath /\n",
            "CAstore :\n",
            "port N\n",
        ] {
            assert!(out.contains(line), "{line}{out}");
        }
    }

    #[test]
    fn options_print_as_they_are_read_before_a_later_error() {
        let (code, out, err) = run(&["list", "-options", "help", "-bogus"], b"");
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (
                1,
                "help -\n- -\n",
                "list: Unknown option: -bogus\nlist: Use -help for summary.\n"
            )
        );
        let (_, out, _) = run(&["list", "-1", "-digest-commands", "-options", "help"], b"");
        assert!(out.starts_with("help -\n- -\nblake2b512\n"), "{out}");
    }

    #[test]
    fn options_of_cipher_digest_and_unknown_commands() {
        let enc = run(&["list", "-options", "enc"], b"").1;
        for name in ["aes-128-cbc", "base64"] {
            assert_eq!(run(&["list", "-options", name], b"").1, enc, "{name}");
        }
        assert_eq!(
            run(&["list", "-options", "sha256"], b""),
            (0, String::new(), String::new())
        );
        for name in ["aes128", "AES-128-CBC", "SHA256", "bogus"] {
            assert_eq!(
                run(&["list", "-options", name, "-options", "help"], b""),
                (
                    0,
                    "help -\n- -\n".to_string(),
                    format!("Invalid command '{name}'; type \"help\" for a list.\n")
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn digest_commands_are_those_dgst_runs() {
        assert_eq!(
            DIGEST_COMMANDS[..4],
            ["blake2b512", "blake2s256", "md5", "rmd160"]
        );
        for name in DIGEST_COMMANDS {
            let (_, _, err) = run(&[name, "-help"], b"");
            assert!(err.starts_with(&format!("Usage: {name} ")), "{name}: {err}");
        }
    }

    #[test]
    fn cipher_commands_leave_out_base64() {
        let (_, out, _) = run(&["list", "-1", "-cipher-commands"], b"");
        let help = run(&["help"], b"").2;
        assert!(!out.contains("base64"), "{out}");
        assert!(help.contains("base64"), "{help}");
        assert_eq!(out.lines().count(), 42);
    }

    /// The TLS signature schemes are those oxi-ssl-tls runs in TLS 1.3 or
    /// TLS 1.2, each once.
    #[test]
    fn tls_signatures_are_those_the_tls_library_runs() {
        let mut listed = TLS_SIGNATURES.to_vec();
        listed.sort_unstable_by_key(|scheme| scheme.code());
        let runs: Vec<SignatureScheme> = SignatureScheme::ALL
            .iter()
            .copied()
            .filter(|scheme| scheme.is_supported() || scheme.is_supported_tls12())
            .collect();
        assert_eq!(listed, runs);
        let (_, out, _) = run(&["list", "-tls-signature-algorithms", "-select", "x"], b"");
        assert_eq!(
            out,
            "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:ed448:\
             rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
             rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:\
             rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:mldsa44:mldsa65:mldsa87:\
             slhdsa_sha2_128s:slhdsa_sha2_128f:slhdsa_sha2_192s:slhdsa_sha2_192f:\
             slhdsa_sha2_256s:slhdsa_sha2_256f:slhdsa_shake_128s:slhdsa_shake_128f:\
             slhdsa_shake_192s:slhdsa_shake_192f:slhdsa_shake_256s:slhdsa_shake_256f\n"
        );
    }

    #[test]
    fn asymmetric_ciphers_are_rsa() {
        let line = "  { 1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption } @ default\n";
        assert_eq!(run(&["list", "-asymcipher-algorithms"], b"").1, line);
        let none = run(&["list", "-asymcipher-algorithms", "-select", "SM2"], b"").1;
        assert_eq!(none, " -\n");
    }

    /// Every object the oracle lists has a line, from oxi-ssl's own tables.
    #[test]
    fn every_listed_object_prints() {
        let (_, out, _) = run(&["list", "-objects"], b"");
        assert_eq!(out.lines().count(), objects::OBJECTS.len());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            [lines[0], lines[5], lines[32], lines[671]],
            [
                "rsadsi = RSA Data Security, Inc., 1.2.840.113549",
                "rsaEncryption = 1.2.840.113549.1.1.1",
                "# None-OID object: DES-EDE3, des-ede3",
                "identified-organization = 1.3",
            ]
        );
    }

    #[test]
    fn all_algorithms_puts_each_table_under_its_heading() {
        let (_, out, _) = run(&["list", "-all-algorithms", "-select", "X25519"], b"");
        assert_eq!(
            out,
            "Digests:\n Provided:\n\nSymmetric Ciphers:\n Legacy:\n Provided:\n\n\
             Provided KDFs and PDFs:\n\nProvided MACs:\n\n\
             Provided Asymmetric Encryption:\n -\n\n\
             Provided Key Exchange:\n  { 1.3.101.110, X25519 } @ default\n\n\
             Provided Signatures:\n -\n\nProvided Key encapsulation:\n -\n\n\
             Provided Key managers:\n  Name: OpenSSL X25519 implementation\n    \
             Type: Provider Algorithm\n    IDs: { 1.3.101.110, X25519 } @ default\n"
        );
        let (_, all, _) = run(&["list", "-all-algorithms"], b"");
        let managers = all
            .split("Provided Key managers:\n")
            .nth(1)
            .unwrap_or_default();
        let names: Vec<&str> = managers
            .lines()
            .filter_map(|line| line.strip_prefix("  Name: OpenSSL "))
            .collect();
        assert_eq!(
            (names[12], names[13], names[24], names.len()),
            (
                "SLH-DSA-SHA2-128s implementation",
                "SLH-DSA-SHA2-128f implementation",
                "ML-KEM-512 implementation",
                27
            )
        );
    }

    #[test]
    fn verbose_lists_what_a_mac_or_kdf_takes() {
        let (_, out, _) = run(
            &["list", "-verbose", "-mac-algorithms", "-select", "poly1305"],
            b"",
        );
        assert_eq!(
            out,
            "Provided MACs:\n  POLY1305 @ default\n    settable operation parameters:\n      \
             key: octet string (arbitrary size)\n"
        );
        let (_, out, _) = run(
            &["list", "-verbose", "-kdf-algorithms", "-select", "pbkdf2"],
            b"",
        );
        assert!(
            out.ends_with(
                "      iter: unsigned integer (max 8 bytes large)\n      \
                 pkcs5: integer (max 4 bytes large)\n"
            ),
            "{out}"
        );
        let (_, quiet, _) = run(&["list", "-kdf-algorithms", "-mac-algorithms"], b"");
        let (_, kems, _) = run(&["list", "-verbose", "-kem-algorithms"], b"");
        assert!(!quiet.contains("settable") && !kems.contains("settable"));
        let (_, all, _) = run(
            &["list", "-verbose", "-all-algorithms", "-select", "HMAC"],
            b"",
        );
        assert!(
            all.contains("  HMAC @ default\n    settable operation parameters:\n"),
            "{all}"
        );
    }
}
