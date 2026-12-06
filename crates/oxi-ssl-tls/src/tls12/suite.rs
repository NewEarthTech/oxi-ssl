//! TLS 1.2 cipher suites: the ECDHE suites of OpenSSL 4.1.1's DEFAULT
//! list (RFC 8422, RFC 5289, RFC 7905, RFC 5246 Appendix A.5).

use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_pkey::ec::Curve;

use crate::NamedGroup;
use crate::suite::SuiteHash;

/// How a TLS 1.2 suite authenticates the server's ECDHE share: the key of
/// the server's certificate (RFC 8422 §5.3).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tls12Authentication {
    /// `ECDHE_ECDSA`: an ECDSA, Ed25519, or Ed448 key.
    Ecdsa,
    /// `ECDHE_RSA`: an RSA key, under rsaEncryption or RSASSA-PSS.
    Rsa,
}

impl Tls12Authentication {
    /// Whether a certificate's `key` authenticates suites of this kind
    /// (RFC 8422 §5.3).
    pub(crate) fn takes(self, key: &PublicKey) -> bool {
        match self {
            Self::Ecdsa => matches!(
                key,
                PublicKey::Ec { .. } | PublicKey::Ed25519(_) | PublicKey::Ed448(_)
            ),
            Self::Rsa => matches!(key, PublicKey::Rsa(_) | PublicKey::RsaPss { .. }),
        }
    }

    /// The kind of suite a certificate's private `key` authenticates, if
    /// any.
    pub(crate) fn of_private(key: &PrivateKey) -> Option<Self> {
        match key {
            PrivateKey::Ec { .. } | PrivateKey::Ed25519(_) | PrivateKey::Ed448(_) => {
                Some(Self::Ecdsa)
            }
            PrivateKey::Rsa(_) | PrivateKey::RsaPss { .. } => Some(Self::Rsa),
            _ => None,
        }
    }

    /// The `ClientCertificateType` of a client certificate of this kind
    /// (RFC 5246 §7.4.4, RFC 8422 §5.5).
    pub(crate) const fn certificate_type(self) -> u8 {
        match self {
            Self::Ecdsa => crate::tls12::message::ECDSA_SIGN,
            Self::Rsa => crate::tls12::message::RSA_SIGN,
        }
    }
}

/// The group of an EC key's curve, which a TLS 1.2 server must find in
/// the client's `supported_groups` before it presents an ECDSA
/// certificate (RFC 8422 §5.1, §5.3).
pub(crate) fn curve_group(key: &PrivateKey) -> Option<NamedGroup> {
    let PrivateKey::Ec { key, .. } = key else {
        return None;
    };
    match key.curve() {
        Curve::P256 => Some(NamedGroup::Secp256r1),
        Curve::P384 => Some(NamedGroup::Secp384r1),
        Curve::P521 => Some(NamedGroup::Secp521r1),
        _ => None,
    }
}

/// The MAC of a CBC suite: HMAC with this hash (RFC 5246 §6.2.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum MacHash {
    Sha1,
    Sha256,
    Sha384,
}

impl MacHash {
    /// The MAC's length, which is also its key's (RFC 5246 §6.3).
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

/// The record protection of a TLS 1.2 suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RecordCipher {
    /// AES-GCM with a 4-byte implicit and an 8-byte explicit nonce (RFC
    /// 5288 §3), the key 16 or 32 bytes.
    AesGcm { key_len: usize },
    /// ChaCha20-Poly1305 with a 12-byte implicit nonce (RFC 7905 §2).
    ChaCha20Poly1305,
    /// AES-CBC with an explicit IV, and HMAC (RFC 5246 §6.2.3.2), MAC then
    /// encrypt unless encrypt-then-MAC is negotiated (RFC 7366).
    AesCbc { key_len: usize, mac: MacHash },
}

impl RecordCipher {
    /// The key block's lengths for one direction: MAC key, encryption
    /// key, and implicit IV (RFC 5246 §6.3).
    pub(crate) const fn key_block_lengths(self) -> (usize, usize, usize) {
        match self {
            Self::AesGcm { key_len } => (0, key_len, 4),
            Self::ChaCha20Poly1305 => (0, 32, 12),
            Self::AesCbc { key_len, mac } => (mac.len(), key_len, 0),
        }
    }
}

macro_rules! tls12_suites {
    ($($(#[$doc:meta])* $variant:ident = $code:literal, $name:literal, $openssl:literal,
       $auth:ident, $cipher:expr, $hash:ident;)*) => {
        /// A TLS 1.2 cipher suite: an ECDHE key exchange, the key that
        /// authenticates it, the record protection, and the PRF's hash.
        ///
        /// These are the ECDHE suites of OpenSSL 4.1.1's DEFAULT list, in
        /// its order. The DHE, RSA key exchange, PSK, SRP, and CCM suites
        /// are not implemented, so a client never offers them and a server
        /// never picks them; the type is non-exhaustive.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Tls12CipherSuite {
            $($(#[$doc])* $variant,)*
        }

        impl Tls12CipherSuite {
            /// Every suite, in OpenSSL 4.1.1's DEFAULT order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The IANA code point.
            pub const fn code(self) -> u16 {
                match self {
                    $(Self::$variant => $code,)*
                }
            }

            /// The IANA name, such as
            /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// The name OpenSSL prints and takes in `-cipher`, such as
            /// `ECDHE-ECDSA-AES128-GCM-SHA256` (openssl-ciphers(1)).
            pub const fn openssl_name(self) -> &'static str {
                match self {
                    $(Self::$variant => $openssl,)*
                }
            }

            /// The key the server's certificate holds.
            pub const fn authentication(self) -> Tls12Authentication {
                match self {
                    $(Self::$variant => Tls12Authentication::$auth,)*
                }
            }

            pub(crate) const fn record_cipher(self) -> RecordCipher {
                match self {
                    $(Self::$variant => $cipher,)*
                }
            }

            pub(crate) const fn prf_hash(self) -> SuiteHash {
                match self {
                    $(Self::$variant => SuiteHash::$hash,)*
                }
            }
        }
    };
}

const AES128_GCM: RecordCipher = RecordCipher::AesGcm { key_len: 16 };
const AES256_GCM: RecordCipher = RecordCipher::AesGcm { key_len: 32 };
const CHACHA: RecordCipher = RecordCipher::ChaCha20Poly1305;

const fn cbc(key_len: usize, mac: MacHash) -> RecordCipher {
    RecordCipher::AesCbc { key_len, mac }
}

tls12_suites! {
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (0xC02C, RFC 5289).
    EcdheEcdsaAes256GcmSha384 = 0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", Ecdsa, AES256_GCM, Sha384;
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (0xC030, RFC 5289).
    EcdheRsaAes256GcmSha384 = 0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", Rsa, AES256_GCM, Sha384;
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (0xCCA9, RFC 7905).
    EcdheEcdsaChaCha20Poly1305 = 0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", Ecdsa, CHACHA, Sha256;
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (0xCCA8, RFC 7905).
    EcdheRsaChaCha20Poly1305 = 0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", Rsa, CHACHA, Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (0xC02B, RFC 5289).
    EcdheEcdsaAes128GcmSha256 = 0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", Ecdsa, AES128_GCM, Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (0xC02F, RFC 5289).
    EcdheRsaAes128GcmSha256 = 0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", Rsa, AES128_GCM, Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384` (0xC024, RFC 5289).
    EcdheEcdsaAes256CbcSha384 = 0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384", Ecdsa, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` (0xC028, RFC 5289).
    EcdheRsaAes256CbcSha384 = 0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384", Rsa, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` (0xC023, RFC 5289).
    EcdheEcdsaAes128CbcSha256 = 0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256", Ecdsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` (0xC027, RFC 5289).
    EcdheRsaAes128CbcSha256 = 0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256", Rsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` (0xC00A, RFC 8422).
    EcdheEcdsaAes256CbcSha = 0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA", Ecdsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` (0xC014, RFC 8422).
    EcdheRsaAes256CbcSha = 0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA", Rsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA` (0xC009, RFC 8422).
    EcdheEcdsaAes128CbcSha = 0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA", Ecdsa, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (0xC013, RFC 8422).
    EcdheRsaAes128CbcSha = 0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA", Rsa, cbc(16, MacHash::Sha1), Sha256;
}

impl Tls12CipherSuite {
    /// The suite with IANA code point `code`, if it is one of these.
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|suite| suite.code() == code)
    }

    /// The suite named `name`, as [`name`](Self::name) or
    /// [`openssl_name`](Self::openssl_name) spells it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|suite| suite.name() == name || suite.openssl_name() == name)
    }

    /// Whether records are AES-CBC with HMAC, where encrypt-then-MAC
    /// applies (RFC 7366 §3).
    pub const fn is_cbc(self) -> bool {
        matches!(self.record_cipher(), RecordCipher::AesCbc { .. })
    }
}

impl core::fmt::Display for Tls12CipherSuite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// A TLS version this crate negotiates.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolVersion {
    /// TLS 1.2 (RFC 5246), 0x0303.
    Tls12,
    /// TLS 1.3 (RFC 9846), 0x0304.
    Tls13,
}

impl ProtocolVersion {
    /// The wire code.
    pub const fn code(self) -> u16 {
        match self {
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MacHash, RecordCipher, Tls12Authentication, Tls12CipherSuite};
    use crate::suite::SuiteHash;

    #[test]
    fn the_suites_are_openssl_4_1_1_defaults_ecdhe_rows_in_order() {
        let names: Vec<&str> = Tls12CipherSuite::ALL
            .iter()
            .map(|suite| suite.openssl_name())
            .collect();
        assert_eq!(
            names,
            [
                "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-ECDSA-CHACHA20-POLY1305",
                "ECDHE-RSA-CHACHA20-POLY1305",
                "ECDHE-ECDSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDHE-ECDSA-AES256-SHA384",
                "ECDHE-RSA-AES256-SHA384",
                "ECDHE-ECDSA-AES128-SHA256",
                "ECDHE-RSA-AES128-SHA256",
                "ECDHE-ECDSA-AES256-SHA",
                "ECDHE-RSA-AES256-SHA",
                "ECDHE-ECDSA-AES128-SHA",
                "ECDHE-RSA-AES128-SHA",
            ]
        );
        let codes: Vec<u16> = Tls12CipherSuite::ALL.iter().map(|s| s.code()).collect();
        assert_eq!(
            codes,
            [
                0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc024, 0xc028, 0xc023, 0xc027,
                0xc00a, 0xc014, 0xc009, 0xc013
            ]
        );
    }

    #[test]
    fn names_and_codes_round_trip_and_pending_suites_are_unknown() {
        for &suite in Tls12CipherSuite::ALL {
            assert_eq!(Tls12CipherSuite::from_code(suite.code()), Some(suite));
            assert_eq!(Tls12CipherSuite::from_name(suite.name()), Some(suite));
            assert_eq!(
                Tls12CipherSuite::from_name(suite.openssl_name()),
                Some(suite)
            );
            assert!(suite.name().contains(match suite.authentication() {
                Tls12Authentication::Ecdsa => "_ECDSA_",
                Tls12Authentication::Rsa => "_RSA_",
            }));
        }
        // DHE-RSA, RSA key exchange, PSK, SRP, CCM, and the TLS 1.3 suites.
        for code in [
            0x009f, 0xccaa, 0x009d, 0x002f, 0x00a9, 0xccad, 0xc0b0, 0xc021, 0xc0ac, 0x1301, 0x5600,
            0x00ff,
        ] {
            assert_eq!(Tls12CipherSuite::from_code(code), None, "{code:#06x}");
        }
    }

    #[test]
    fn each_suite_knows_its_record_cipher_and_prf_hash() {
        use Tls12CipherSuite as S;
        assert_eq!(
            S::EcdheRsaAes256CbcSha.record_cipher(),
            RecordCipher::AesCbc {
                key_len: 32,
                mac: MacHash::Sha1
            }
        );
        assert_eq!(S::EcdheRsaAes256CbcSha.prf_hash(), SuiteHash::Sha256);
        assert_eq!(S::EcdheEcdsaAes256CbcSha384.prf_hash(), SuiteHash::Sha384);
        assert_eq!(S::EcdheEcdsaAes256GcmSha384.prf_hash(), SuiteHash::Sha384);
        assert_eq!(
            S::EcdheRsaChaCha20Poly1305
                .record_cipher()
                .key_block_lengths(),
            (0, 32, 12)
        );
        assert_eq!(
            S::EcdheRsaAes128GcmSha256
                .record_cipher()
                .key_block_lengths(),
            (0, 16, 4)
        );
        assert_eq!(
            S::EcdheEcdsaAes128CbcSha256
                .record_cipher()
                .key_block_lengths(),
            (32, 16, 0)
        );
        assert!(S::EcdheEcdsaAes128CbcSha.is_cbc());
        assert!(!S::EcdheEcdsaAes128GcmSha256.is_cbc());
    }
}
