//! TLS 1.2 cipher suites: those of OpenSSL 4.1.1's DEFAULT list but SRP,
//! with ECDHE (RFC 8422, RFC 5289, RFC 7905), finite-field DHE (RFC 5246,
//! RFC 7919), RSA (RFC 5246), and pre-shared-key (RFC 4279, RFC 5487, RFC
//! 5489) key exchange, and the AES-CCM suites (RFC 6655, RFC 7251) that its
//! ALL list adds.

use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_pkey::ec::Curve;
use oxi_ssl_x509::{Certificate, KeyUsage};

use crate::NamedGroup;
use crate::suite::SuiteHash;

/// How a TLS 1.2 suite agrees on the pre-master secret.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tls12KeyExchange {
    /// ECDHE (RFC 8422): the server's share, signed by its certificate's
    /// key.
    Ecdhe,
    /// RSA (RFC 5246 §7.4.7.1): the client encrypts the pre-master secret
    /// to the key of the server's certificate. No forward secrecy.
    Rsa,
    /// A pre-shared key alone (RFC 4279 §2). No forward secrecy and no
    /// certificate.
    Psk,
    /// ECDHE and a pre-shared key (RFC 5489): an unsigned ECDHE share, the
    /// pre-shared key authenticating both sides.
    EcdhePsk,
    /// RSA and a pre-shared key (RFC 4279 §4): the server's certificate
    /// and the pre-shared key both authenticate it.
    RsaPsk,
    /// Finite-field Diffie-Hellman (RFC 5246 §7.4.3, RFC 7919): the
    /// server's share in a named group, signed by its certificate's RSA
    /// key, and a fresh key pair on each side for every handshake.
    Dhe,
    /// Finite-field Diffie-Hellman and a pre-shared key (RFC 4279 §3): an
    /// unsigned share, the pre-shared key authenticating both sides.
    DhePsk,
}

impl Tls12KeyExchange {
    /// Whether the suite takes a pre-shared key.
    pub const fn uses_psk(self) -> bool {
        matches!(
            self,
            Self::Psk | Self::EcdhePsk | Self::RsaPsk | Self::DhePsk
        )
    }

    /// Whether the server sends a certificate.
    pub const fn has_certificate(self) -> bool {
        matches!(self, Self::Ecdhe | Self::Rsa | Self::RsaPsk | Self::Dhe)
    }

    /// Whether the suite runs an ECDHE exchange.
    pub const fn uses_ecdhe(self) -> bool {
        matches!(self, Self::Ecdhe | Self::EcdhePsk)
    }

    /// Whether the suite runs a finite-field Diffie-Hellman exchange.
    pub const fn uses_dhe(self) -> bool {
        matches!(self, Self::Dhe | Self::DhePsk)
    }

    /// Whether the client encrypts a pre-master secret to the server's RSA
    /// key.
    pub const fn uses_rsa_encryption(self) -> bool {
        matches!(self, Self::Rsa | Self::RsaPsk)
    }

    /// Whether a server may ask for a client certificate: in the suites
    /// where the server presents one, as OpenSSL asks in RSA_PSK too, and
    /// not in PSK, ECDHE_PSK, and DHE_PSK, which authenticate the client
    /// with the key alone (RFC 4279 §2).
    pub(crate) const fn allows_client_certificate(self) -> bool {
        self.has_certificate()
    }
}

/// How a TLS 1.2 suite authenticates the server: the key of its
/// certificate (RFC 8422 §5.3, RFC 5246 §7.4.2), or the pre-shared key.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tls12Authentication {
    /// An ECDSA, Ed25519, or Ed448 key, which signs the ECDHE share.
    Ecdsa,
    /// An RSA key: under rsaEncryption or RSASSA-PSS to sign an ECDHE or
    /// DHE share, under rsaEncryption alone to decrypt a pre-master secret.
    Rsa,
    /// The pre-shared key, with no certificate.
    Psk,
}

impl Tls12Authentication {
    /// Whether a certificate's `key` signs ECDHE or DHE shares for suites
    /// of this kind (RFC 8422 §5.3, RFC 5246 §7.4.2).
    pub(crate) fn takes(self, key: &PublicKey) -> bool {
        match self {
            Self::Ecdsa => matches!(
                key,
                PublicKey::Ec { .. } | PublicKey::Ed25519(_) | PublicKey::Ed448(_)
            ),
            Self::Rsa => matches!(key, PublicKey::Rsa(_) | PublicKey::RsaPss { .. }),
            Self::Psk => false,
        }
    }

    /// The kind of suite a certificate's private `key` signs for, if any.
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
    pub(crate) const fn certificate_type(self) -> Option<u8> {
        match self {
            Self::Ecdsa => Some(crate::tls12::message::ECDSA_SIGN),
            Self::Rsa => Some(crate::tls12::message::RSA_SIGN),
            Self::Psk => None,
        }
    }
}

/// Whether `certificate` lets its key sign a key exchange: it has no
/// keyUsage, or one with digitalSignature (RFC 5246 §7.4.2, RFC 8422 §5.3).
/// A keyUsage that does not decode lets it sign nothing.
pub(crate) fn usage_signs(certificate: &Certificate) -> bool {
    match certificate.extensions().find::<KeyUsage>() {
        Ok(None) => true,
        Ok(Some(usage)) => usage.contains(KeyUsage::DIGITAL_SIGNATURE),
        Err(_) => false,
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
    /// AES-CCM with the nonce AES-GCM's has (RFC 6655 §3), the key 16 or
    /// 32 bytes and the tag 16 or, for the `_8` suites, 8 (RFC 6655 §4).
    AesCcm { key_len: usize, tag_len: usize },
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
            Self::AesGcm { key_len } | Self::AesCcm { key_len, .. } => (0, key_len, 4),
            Self::ChaCha20Poly1305 => (0, 32, 12),
            Self::AesCbc { key_len, mac } => (mac.len(), key_len, 0),
        }
    }
}

macro_rules! tls12_suites {
    ($($(#[$doc:meta])* $variant:ident = $code:literal, $name:literal, $openssl:literal,
       $kx:ident, $auth:ident, $cipher:expr, $hash:ident;)*) => {
        /// A TLS 1.2 cipher suite: its key exchange, how it authenticates
        /// the server, its record protection, and its PRF's hash.
        ///
        /// These are the suites of OpenSSL 4.1.1's DEFAULT list without the
        /// SRP ones, then the AES-CCM suites its ALL list adds, in that
        /// list's order. They keep OpenSSL's order except that the
        /// ChaCha20-Poly1305 suites come first: this crate has no AES-NI,
        /// which would need `unsafe`, so its AES-256-GCM protects 16 KiB
        /// records 36 to 49 times slower than OpenSSL's, and
        /// ChaCha20-Poly1305 gives up nothing in security (ADR 0011). The
        /// PSK suites run only
        /// with a pre-shared key configured. The type is non-exhaustive.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Tls12CipherSuite {
            $($(#[$doc])* $variant,)*
        }

        impl Tls12CipherSuite {
            /// Every suite: those of OpenSSL 4.1.1's DEFAULT list, the
            /// ChaCha20-Poly1305 ones first and the rest in its order, then
            /// the AES-CCM ones.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The IANA code point.
            pub const fn code(self) -> u16 {
                match self {
                    $(Self::$variant => $code,)*
                }
            }

            /// The suite with IANA code point `code`, if it is one of
            /// these: one match, so a ClientHello's suites cost the same
            /// each, however many suites there are.
            pub const fn from_code(code: u16) -> Option<Self> {
                match code {
                    $($code => Some(Self::$variant),)*
                    _ => None,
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

            /// How the pre-master secret is agreed.
            pub const fn key_exchange(self) -> Tls12KeyExchange {
                match self {
                    $(Self::$variant => Tls12KeyExchange::$kx,)*
                }
            }

            /// How the server is authenticated: the key its certificate
            /// holds, or the pre-shared key.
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

const fn ccm(key_len: usize, tag_len: usize) -> RecordCipher {
    RecordCipher::AesCcm { key_len, tag_len }
}

tls12_suites! {
    /// `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (0xCCA9, RFC 7905).
    EcdheEcdsaChaCha20Poly1305 = 0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", Ecdhe, Ecdsa, CHACHA, Sha256;
    /// `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (0xCCA8, RFC 7905).
    EcdheRsaChaCha20Poly1305 = 0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", Ecdhe, Rsa, CHACHA, Sha256;
    /// `TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (0xCCAA, RFC 7905).
    DheRsaChaCha20Poly1305 = 0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE-RSA-CHACHA20-POLY1305", Dhe, Rsa, CHACHA, Sha256;
    /// `TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xCCAE, RFC 7905).
    RsaPskChaCha20Poly1305 = 0xccae, "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", "RSA-PSK-CHACHA20-POLY1305", RsaPsk, Rsa, CHACHA, Sha256;
    /// `TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xCCAD, RFC 7905).
    DhePskChaCha20Poly1305 = 0xccad, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "DHE-PSK-CHACHA20-POLY1305", DhePsk, Psk, CHACHA, Sha256;
    /// `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xCCAC, RFC 7905).
    EcdhePskChaCha20Poly1305 = 0xccac, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-PSK-CHACHA20-POLY1305", EcdhePsk, Psk, CHACHA, Sha256;
    /// `TLS_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xCCAB, RFC 7905).
    PskChaCha20Poly1305 = 0xccab, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "PSK-CHACHA20-POLY1305", Psk, Psk, CHACHA, Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (0xC02C, RFC 5289).
    EcdheEcdsaAes256GcmSha384 = 0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", Ecdhe, Ecdsa, AES256_GCM, Sha384;
    /// `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (0xC030, RFC 5289).
    EcdheRsaAes256GcmSha384 = 0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", Ecdhe, Rsa, AES256_GCM, Sha384;
    /// `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384` (0x009F, RFC 5288).
    DheRsaAes256GcmSha384 = 0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384", Dhe, Rsa, AES256_GCM, Sha384;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (0xC02B, RFC 5289).
    EcdheEcdsaAes128GcmSha256 = 0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", Ecdhe, Ecdsa, AES128_GCM, Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (0xC02F, RFC 5289).
    EcdheRsaAes128GcmSha256 = 0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", Ecdhe, Rsa, AES128_GCM, Sha256;
    /// `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256` (0x009E, RFC 5288).
    DheRsaAes128GcmSha256 = 0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256", Dhe, Rsa, AES128_GCM, Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384` (0xC024, RFC 5289).
    EcdheEcdsaAes256CbcSha384 = 0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384", Ecdhe, Ecdsa, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` (0xC028, RFC 5289).
    EcdheRsaAes256CbcSha384 = 0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384", Ecdhe, Rsa, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_DHE_RSA_WITH_AES_256_CBC_SHA256` (0x006B, RFC 5246).
    DheRsaAes256CbcSha256 = 0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256", Dhe, Rsa, cbc(32, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256` (0xC023, RFC 5289).
    EcdheEcdsaAes128CbcSha256 = 0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256", Ecdhe, Ecdsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` (0xC027, RFC 5289).
    EcdheRsaAes128CbcSha256 = 0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256", Ecdhe, Rsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_128_CBC_SHA256` (0x0067, RFC 5246).
    DheRsaAes128CbcSha256 = 0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256", Dhe, Rsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA` (0xC00A, RFC 8422).
    EcdheEcdsaAes256CbcSha = 0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA", Ecdhe, Ecdsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA` (0xC014, RFC 8422).
    EcdheRsaAes256CbcSha = 0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA", Ecdhe, Rsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_256_CBC_SHA` (0x0039, RFC 5246).
    DheRsaAes256CbcSha = 0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA", Dhe, Rsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA` (0xC009, RFC 8422).
    EcdheEcdsaAes128CbcSha = 0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA", Ecdhe, Ecdsa, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA` (0xC013, RFC 8422).
    EcdheRsaAes128CbcSha = 0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA", Ecdhe, Rsa, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_128_CBC_SHA` (0x0033, RFC 5246).
    DheRsaAes128CbcSha = 0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA", Dhe, Rsa, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_RSA_PSK_WITH_AES_256_GCM_SHA384` (0x00AD, RFC 5487).
    RsaPskAes256GcmSha384 = 0x00ad, "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", "RSA-PSK-AES256-GCM-SHA384", RsaPsk, Rsa, AES256_GCM, Sha384;
    /// `TLS_DHE_PSK_WITH_AES_256_GCM_SHA384` (0x00AB, RFC 5487).
    DhePskAes256GcmSha384 = 0x00ab, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", "DHE-PSK-AES256-GCM-SHA384", DhePsk, Psk, AES256_GCM, Sha384;
    /// `TLS_RSA_WITH_AES_256_GCM_SHA384` (0x009D, RFC 5288).
    RsaAes256GcmSha384 = 0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384", Rsa, Rsa, AES256_GCM, Sha384;
    /// `TLS_PSK_WITH_AES_256_GCM_SHA384` (0x00A9, RFC 5487).
    PskAes256GcmSha384 = 0x00a9, "TLS_PSK_WITH_AES_256_GCM_SHA384", "PSK-AES256-GCM-SHA384", Psk, Psk, AES256_GCM, Sha384;
    /// `TLS_RSA_PSK_WITH_AES_128_GCM_SHA256` (0x00AC, RFC 5487).
    RsaPskAes128GcmSha256 = 0x00ac, "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "RSA-PSK-AES128-GCM-SHA256", RsaPsk, Rsa, AES128_GCM, Sha256;
    /// `TLS_DHE_PSK_WITH_AES_128_GCM_SHA256` (0x00AA, RFC 5487).
    DhePskAes128GcmSha256 = 0x00aa, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "DHE-PSK-AES128-GCM-SHA256", DhePsk, Psk, AES128_GCM, Sha256;
    /// `TLS_RSA_WITH_AES_128_GCM_SHA256` (0x009C, RFC 5288).
    RsaAes128GcmSha256 = 0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256", Rsa, Rsa, AES128_GCM, Sha256;
    /// `TLS_PSK_WITH_AES_128_GCM_SHA256` (0x00A8, RFC 5487).
    PskAes128GcmSha256 = 0x00a8, "TLS_PSK_WITH_AES_128_GCM_SHA256", "PSK-AES128-GCM-SHA256", Psk, Psk, AES128_GCM, Sha256;
    /// `TLS_RSA_WITH_AES_256_CBC_SHA256` (0x003D, RFC 5246).
    RsaAes256CbcSha256 = 0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256", Rsa, Rsa, cbc(32, MacHash::Sha256), Sha256;
    /// `TLS_RSA_WITH_AES_128_CBC_SHA256` (0x003C, RFC 5246).
    RsaAes128CbcSha256 = 0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256", Rsa, Rsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384` (0xC038, RFC 5489).
    EcdhePskAes256CbcSha384 = 0xc038, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", "ECDHE-PSK-AES256-CBC-SHA384", EcdhePsk, Psk, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA` (0xC036, RFC 5489).
    EcdhePskAes256CbcSha = 0xc036, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", "ECDHE-PSK-AES256-CBC-SHA", EcdhePsk, Psk, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_RSA_PSK_WITH_AES_256_CBC_SHA384` (0x00B7, RFC 5487).
    RsaPskAes256CbcSha384 = 0x00b7, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384", "RSA-PSK-AES256-CBC-SHA384", RsaPsk, Rsa, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_DHE_PSK_WITH_AES_256_CBC_SHA384` (0x00B3, RFC 5487).
    DhePskAes256CbcSha384 = 0x00b3, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", "DHE-PSK-AES256-CBC-SHA384", DhePsk, Psk, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_RSA_PSK_WITH_AES_256_CBC_SHA` (0x0095, RFC 4279).
    RsaPskAes256CbcSha = 0x0095, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA", "RSA-PSK-AES256-CBC-SHA", RsaPsk, Rsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_DHE_PSK_WITH_AES_256_CBC_SHA` (0x0091, RFC 4279).
    DhePskAes256CbcSha = 0x0091, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA", "DHE-PSK-AES256-CBC-SHA", DhePsk, Psk, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_RSA_WITH_AES_256_CBC_SHA` (0x0035, RFC 5246).
    RsaAes256CbcSha = 0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA", Rsa, Rsa, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_PSK_WITH_AES_256_CBC_SHA384` (0x00AF, RFC 5487).
    PskAes256CbcSha384 = 0x00af, "TLS_PSK_WITH_AES_256_CBC_SHA384", "PSK-AES256-CBC-SHA384", Psk, Psk, cbc(32, MacHash::Sha384), Sha384;
    /// `TLS_PSK_WITH_AES_256_CBC_SHA` (0x008D, RFC 4279).
    PskAes256CbcSha = 0x008d, "TLS_PSK_WITH_AES_256_CBC_SHA", "PSK-AES256-CBC-SHA", Psk, Psk, cbc(32, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256` (0xC037, RFC 5489).
    EcdhePskAes128CbcSha256 = 0xc037, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "ECDHE-PSK-AES128-CBC-SHA256", EcdhePsk, Psk, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA` (0xC035, RFC 5489).
    EcdhePskAes128CbcSha = 0xc035, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "ECDHE-PSK-AES128-CBC-SHA", EcdhePsk, Psk, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_RSA_PSK_WITH_AES_128_CBC_SHA256` (0x00B6, RFC 5487).
    RsaPskAes128CbcSha256 = 0x00b6, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "RSA-PSK-AES128-CBC-SHA256", RsaPsk, Rsa, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_DHE_PSK_WITH_AES_128_CBC_SHA256` (0x00B2, RFC 5487).
    DhePskAes128CbcSha256 = 0x00b2, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "DHE-PSK-AES128-CBC-SHA256", DhePsk, Psk, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_RSA_PSK_WITH_AES_128_CBC_SHA` (0x0094, RFC 4279).
    RsaPskAes128CbcSha = 0x0094, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA", "RSA-PSK-AES128-CBC-SHA", RsaPsk, Rsa, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_DHE_PSK_WITH_AES_128_CBC_SHA` (0x0090, RFC 4279).
    DhePskAes128CbcSha = 0x0090, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA", "DHE-PSK-AES128-CBC-SHA", DhePsk, Psk, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_RSA_WITH_AES_128_CBC_SHA` (0x002F, RFC 5246).
    RsaAes128CbcSha = 0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", Rsa, Rsa, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_PSK_WITH_AES_128_CBC_SHA256` (0x00AE, RFC 5487).
    PskAes128CbcSha256 = 0x00ae, "TLS_PSK_WITH_AES_128_CBC_SHA256", "PSK-AES128-CBC-SHA256", Psk, Psk, cbc(16, MacHash::Sha256), Sha256;
    /// `TLS_PSK_WITH_AES_128_CBC_SHA` (0x008C, RFC 4279).
    PskAes128CbcSha = 0x008c, "TLS_PSK_WITH_AES_128_CBC_SHA", "PSK-AES128-CBC-SHA", Psk, Psk, cbc(16, MacHash::Sha1), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CCM` (0xC0AD, RFC 7251).
    EcdheEcdsaAes256Ccm = 0xc0ad, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE-ECDSA-AES256-CCM", Ecdhe, Ecdsa, ccm(32, 16), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_256_CCM` (0xC09F, RFC 6655).
    DheRsaAes256Ccm = 0xc09f, "TLS_DHE_RSA_WITH_AES_256_CCM", "DHE-RSA-AES256-CCM", Dhe, Rsa, ccm(32, 16), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CCM` (0xC0AC, RFC 7251).
    EcdheEcdsaAes128Ccm = 0xc0ac, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE-ECDSA-AES128-CCM", Ecdhe, Ecdsa, ccm(16, 16), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_128_CCM` (0xC09E, RFC 6655).
    DheRsaAes128Ccm = 0xc09e, "TLS_DHE_RSA_WITH_AES_128_CCM", "DHE-RSA-AES128-CCM", Dhe, Rsa, ccm(16, 16), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8` (0xC0AF, RFC 7251).
    EcdheEcdsaAes256Ccm8 = 0xc0af, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ECDHE-ECDSA-AES256-CCM8", Ecdhe, Ecdsa, ccm(32, 8), Sha256;
    /// `TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8` (0xC0AE, RFC 7251).
    EcdheEcdsaAes128Ccm8 = 0xc0ae, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ECDHE-ECDSA-AES128-CCM8", Ecdhe, Ecdsa, ccm(16, 8), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_256_CCM_8` (0xC0A3, RFC 6655).
    DheRsaAes256Ccm8 = 0xc0a3, "TLS_DHE_RSA_WITH_AES_256_CCM_8", "DHE-RSA-AES256-CCM8", Dhe, Rsa, ccm(32, 8), Sha256;
    /// `TLS_DHE_RSA_WITH_AES_128_CCM_8` (0xC0A2, RFC 6655).
    DheRsaAes128Ccm8 = 0xc0a2, "TLS_DHE_RSA_WITH_AES_128_CCM_8", "DHE-RSA-AES128-CCM8", Dhe, Rsa, ccm(16, 8), Sha256;
    /// `TLS_DHE_PSK_WITH_AES_256_CCM` (0xC0A7, RFC 6655).
    DhePskAes256Ccm = 0xc0a7, "TLS_DHE_PSK_WITH_AES_256_CCM", "DHE-PSK-AES256-CCM", DhePsk, Psk, ccm(32, 16), Sha256;
    /// `TLS_RSA_WITH_AES_256_CCM` (0xC09D, RFC 6655).
    RsaAes256Ccm = 0xc09d, "TLS_RSA_WITH_AES_256_CCM", "AES256-CCM", Rsa, Rsa, ccm(32, 16), Sha256;
    /// `TLS_PSK_WITH_AES_256_CCM` (0xC0A5, RFC 6655).
    PskAes256Ccm = 0xc0a5, "TLS_PSK_WITH_AES_256_CCM", "PSK-AES256-CCM", Psk, Psk, ccm(32, 16), Sha256;
    /// `TLS_DHE_PSK_WITH_AES_128_CCM` (0xC0A6, RFC 6655).
    DhePskAes128Ccm = 0xc0a6, "TLS_DHE_PSK_WITH_AES_128_CCM", "DHE-PSK-AES128-CCM", DhePsk, Psk, ccm(16, 16), Sha256;
    /// `TLS_RSA_WITH_AES_128_CCM` (0xC09C, RFC 6655).
    RsaAes128Ccm = 0xc09c, "TLS_RSA_WITH_AES_128_CCM", "AES128-CCM", Rsa, Rsa, ccm(16, 16), Sha256;
    /// `TLS_PSK_WITH_AES_128_CCM` (0xC0A4, RFC 6655).
    PskAes128Ccm = 0xc0a4, "TLS_PSK_WITH_AES_128_CCM", "PSK-AES128-CCM", Psk, Psk, ccm(16, 16), Sha256;
    /// `TLS_PSK_DHE_WITH_AES_256_CCM_8` (0xC0AB, RFC 6655).
    DhePskAes256Ccm8 = 0xc0ab, "TLS_PSK_DHE_WITH_AES_256_CCM_8", "DHE-PSK-AES256-CCM8", DhePsk, Psk, ccm(32, 8), Sha256;
    /// `TLS_PSK_DHE_WITH_AES_128_CCM_8` (0xC0AA, RFC 6655).
    DhePskAes128Ccm8 = 0xc0aa, "TLS_PSK_DHE_WITH_AES_128_CCM_8", "DHE-PSK-AES128-CCM8", DhePsk, Psk, ccm(16, 8), Sha256;
    /// `TLS_RSA_WITH_AES_256_CCM_8` (0xC0A1, RFC 6655).
    RsaAes256Ccm8 = 0xc0a1, "TLS_RSA_WITH_AES_256_CCM_8", "AES256-CCM8", Rsa, Rsa, ccm(32, 8), Sha256;
    /// `TLS_RSA_WITH_AES_128_CCM_8` (0xC0A0, RFC 6655).
    RsaAes128Ccm8 = 0xc0a0, "TLS_RSA_WITH_AES_128_CCM_8", "AES128-CCM8", Rsa, Rsa, ccm(16, 8), Sha256;
    /// `TLS_PSK_WITH_AES_256_CCM_8` (0xC0A9, RFC 6655).
    PskAes256Ccm8 = 0xc0a9, "TLS_PSK_WITH_AES_256_CCM_8", "PSK-AES256-CCM8", Psk, Psk, ccm(32, 8), Sha256;
    /// `TLS_PSK_WITH_AES_128_CCM_8` (0xC0A8, RFC 6655).
    PskAes128Ccm8 = 0xc0a8, "TLS_PSK_WITH_AES_128_CCM_8", "PSK-AES128-CCM8", Psk, Psk, ccm(16, 8), Sha256;
}

impl Tls12CipherSuite {
    /// The suites of OpenSSL 4.1.1's DEFAULT list that this crate runs,
    /// the ChaCha20-Poly1305 ones first and the rest in its order:
    /// [`ALL`](Self::ALL) without the AES-CCM suites, which that list leaves
    /// out. A configuration offers these unless told otherwise, and a
    /// server picks from them in this order.
    pub const DEFAULT: &'static [Self] = Self::ALL.split_at(53).0;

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

    /// Whether a certificate's `key` serves this suite: it signs the ECDHE
    /// share (RFC 8422 §5.3), or, for RSA key exchange, is an RSA key
    /// under rsaEncryption, which can decrypt the pre-master secret (RFC
    /// 5246 §7.4.2); a PSK or ECDHE_PSK suite takes no certificate.
    pub(crate) fn takes_certificate(self, key: &PublicKey) -> bool {
        if self.key_exchange().uses_rsa_encryption() {
            matches!(key, PublicKey::Rsa(_))
        } else {
            self.authentication().takes(key)
        }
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
    use super::{MacHash, RecordCipher, Tls12Authentication, Tls12CipherSuite, Tls12KeyExchange};
    use crate::suite::SuiteHash;

    /// `openssl ciphers -v -tls1_2 DEFAULT` of 4.1.1 with `-psk` set, in
    /// order, without its SRP rows, which this crate leaves pending.
    const OPENSSL_DEFAULT: [&str; 53] = [
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "DHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-CHACHA20-POLY1305",
        "DHE-RSA-CHACHA20-POLY1305",
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "DHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-SHA384",
        "ECDHE-RSA-AES256-SHA384",
        "DHE-RSA-AES256-SHA256",
        "ECDHE-ECDSA-AES128-SHA256",
        "ECDHE-RSA-AES128-SHA256",
        "DHE-RSA-AES128-SHA256",
        "ECDHE-ECDSA-AES256-SHA",
        "ECDHE-RSA-AES256-SHA",
        "DHE-RSA-AES256-SHA",
        "ECDHE-ECDSA-AES128-SHA",
        "ECDHE-RSA-AES128-SHA",
        "DHE-RSA-AES128-SHA",
        "RSA-PSK-AES256-GCM-SHA384",
        "DHE-PSK-AES256-GCM-SHA384",
        "RSA-PSK-CHACHA20-POLY1305",
        "DHE-PSK-CHACHA20-POLY1305",
        "ECDHE-PSK-CHACHA20-POLY1305",
        "AES256-GCM-SHA384",
        "PSK-AES256-GCM-SHA384",
        "PSK-CHACHA20-POLY1305",
        "RSA-PSK-AES128-GCM-SHA256",
        "DHE-PSK-AES128-GCM-SHA256",
        "AES128-GCM-SHA256",
        "PSK-AES128-GCM-SHA256",
        "AES256-SHA256",
        "AES128-SHA256",
        "ECDHE-PSK-AES256-CBC-SHA384",
        "ECDHE-PSK-AES256-CBC-SHA",
        "RSA-PSK-AES256-CBC-SHA384",
        "DHE-PSK-AES256-CBC-SHA384",
        "RSA-PSK-AES256-CBC-SHA",
        "DHE-PSK-AES256-CBC-SHA",
        "AES256-SHA",
        "PSK-AES256-CBC-SHA384",
        "PSK-AES256-CBC-SHA",
        "ECDHE-PSK-AES128-CBC-SHA256",
        "ECDHE-PSK-AES128-CBC-SHA",
        "RSA-PSK-AES128-CBC-SHA256",
        "DHE-PSK-AES128-CBC-SHA256",
        "RSA-PSK-AES128-CBC-SHA",
        "DHE-PSK-AES128-CBC-SHA",
        "AES128-SHA",
        "PSK-AES128-CBC-SHA256",
        "PSK-AES128-CBC-SHA",
    ];

    /// The AES-CCM rows of `openssl ciphers -v -tls1_2 ALL:@SECLEVEL=0`,
    /// in order.
    const OPENSSL_CCM: [&str; 20] = [
        "ECDHE-ECDSA-AES256-CCM",
        "DHE-RSA-AES256-CCM",
        "ECDHE-ECDSA-AES128-CCM",
        "DHE-RSA-AES128-CCM",
        "ECDHE-ECDSA-AES256-CCM8",
        "ECDHE-ECDSA-AES128-CCM8",
        "DHE-RSA-AES256-CCM8",
        "DHE-RSA-AES128-CCM8",
        "DHE-PSK-AES256-CCM",
        "AES256-CCM",
        "PSK-AES256-CCM",
        "DHE-PSK-AES128-CCM",
        "AES128-CCM",
        "PSK-AES128-CCM",
        "DHE-PSK-AES256-CCM8",
        "DHE-PSK-AES128-CCM8",
        "AES256-CCM8",
        "AES128-CCM8",
        "PSK-AES256-CCM8",
        "PSK-AES128-CCM8",
    ];

    #[test]
    fn the_suites_are_openssl_4_1_1s_with_chacha20_poly1305_first() {
        let names = |suites: &[Tls12CipherSuite]| -> Vec<&str> {
            suites.iter().map(|suite| suite.openssl_name()).collect()
        };
        let chacha = |name: &&str| name.contains("CHACHA20-POLY1305");
        let first: Vec<&str> = OPENSSL_DEFAULT.iter().copied().filter(chacha).collect();
        assert_eq!(first.len(), 7);
        let then = OPENSSL_DEFAULT.iter().copied().filter(|name| !chacha(name));
        let expected: Vec<&str> = first.iter().copied().chain(then).collect();
        assert_eq!(names(Tls12CipherSuite::DEFAULT), expected);
        assert_eq!(
            names(&Tls12CipherSuite::ALL[Tls12CipherSuite::DEFAULT.len()..]),
            OPENSSL_CCM
        );
        assert!(
            Tls12CipherSuite::DEFAULT
                .iter()
                .all(|suite| !matches!(suite.record_cipher(), RecordCipher::AesCcm { .. }))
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
            let kx = match suite.key_exchange() {
                Tls12KeyExchange::Ecdhe => "TLS_ECDHE_",
                Tls12KeyExchange::Rsa => "TLS_RSA_WITH",
                Tls12KeyExchange::Psk => "TLS_PSK_",
                Tls12KeyExchange::EcdhePsk => "TLS_ECDHE_PSK_",
                Tls12KeyExchange::RsaPsk => "TLS_RSA_PSK_",
                Tls12KeyExchange::Dhe => "TLS_DHE_RSA_",
                // RFC 6655 names the CCM_8 ones TLS_PSK_DHE_.
                Tls12KeyExchange::DhePsk if suite.name().starts_with("TLS_PSK_DHE_") => {
                    "TLS_PSK_DHE_"
                }
                Tls12KeyExchange::DhePsk => "TLS_DHE_PSK_",
            };
            assert!(suite.name().starts_with(kx), "{suite}");
            let auth = match suite.authentication() {
                Tls12Authentication::Ecdsa => "_ECDSA_",
                Tls12Authentication::Rsa => "RSA_",
                Tls12Authentication::Psk => "PSK_",
            };
            assert!(suite.name().contains(auth), "{suite}");
        }
        // SRP, ARIA, Camellia, DSS, the TLS 1.3 suites, and the signaling
        // suites.
        for code in [
            0xc01f, 0xc021, 0xc051, 0xc072, 0x00a3, 0x1301, 0x5600, 0x00ff,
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
        assert_eq!(S::PskAes256Ccm8.prf_hash(), SuiteHash::Sha256);
        assert_eq!(S::RsaPskAes256CbcSha384.prf_hash(), SuiteHash::Sha384);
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
            S::RsaAes256Ccm8.record_cipher(),
            RecordCipher::AesCcm {
                key_len: 32,
                tag_len: 8
            }
        );
        assert_eq!(
            S::RsaAes256Ccm8.record_cipher().key_block_lengths(),
            (0, 32, 4)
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

    #[test]
    fn key_exchanges_say_what_they_need() {
        use Tls12KeyExchange as Kx;
        let rows = [
            (Kx::Ecdhe, false, true, true, false, true),
            (Kx::Rsa, false, true, false, true, true),
            (Kx::Psk, true, false, false, false, false),
            (Kx::EcdhePsk, true, false, true, false, false),
            (Kx::RsaPsk, true, true, false, true, true),
        ];
        for (kx, psk, certificate, ecdhe, rsa, client_certificate) in rows {
            assert_eq!(kx.uses_psk(), psk, "{kx:?}");
            assert_eq!(kx.has_certificate(), certificate, "{kx:?}");
            assert_eq!(kx.uses_ecdhe(), ecdhe, "{kx:?}");
            assert_eq!(kx.uses_rsa_encryption(), rsa, "{kx:?}");
            assert_eq!(kx.allows_client_certificate(), client_certificate, "{kx:?}");
        }
    }
}
