//! TLS 1.3 cipher suites (RFC 9846 §9.1 and Appendix B.4).

use oxi_ssl_hash::Algorithm;

/// A TLS 1.3 cipher suite: the AEAD that protects records and the hash of
/// HKDF and the transcript.
///
/// The two AES-CCM suites (Appendix B.4) are off by default, as in
/// OpenSSL, and run when a configuration lists them; OpenSSL takes
/// `TLS_AES_128_CCM_8_SHA256`, with its 64-bit tag, only at security level
/// 0. The type is non-exhaustive, so a suite can join it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (0x1301).
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (0x1302).
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (0x1303).
    ChaCha20Poly1305Sha256,
    /// `TLS_AES_128_CCM_SHA256` (0x1304).
    Aes128CcmSha256,
    /// `TLS_AES_128_CCM_8_SHA256` (0x1305): AES-128-CCM with an 8-byte tag.
    Aes128Ccm8Sha256,
}

/// The record cipher of a [`CipherSuite`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AeadAlgorithm {
    /// AES-128-GCM (NIST SP 800-38D).
    Aes128Gcm,
    /// AES-256-GCM (NIST SP 800-38D).
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305,
    /// AES-128-CCM with a 16-byte tag (NIST SP 800-38C, RFC 5116's
    /// AEAD_AES_128_CCM).
    Aes128Ccm,
    /// AES-128-CCM with an 8-byte tag (RFC 6655's AEAD_AES_128_CCM_8).
    Aes128Ccm8,
}

impl AeadAlgorithm {
    /// The key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Ccm | Self::Aes128Ccm8 => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// The tag length in bytes: 8 for AES-128-CCM-8, 16 for the others.
    pub const fn tag_len(self) -> usize {
        match self {
            Self::Aes128Ccm8 => 8,
            _ => TAG_LEN,
        }
    }
}

/// The per-record nonce length of every suite here: the larger of 8 and
/// the AEAD's minimum nonce length N_MIN, which is 12 for every AEAD here
/// (§5.3, RFC 5116, RFC 6655 §3).
pub(crate) const IV_LEN: usize = 12;

/// The tag length of every AEAD here but AES-128-CCM-8's, and the longest.
pub(crate) const TAG_LEN: usize = 16;

/// The longest hash output of any suite: SHA-384's.
pub(crate) const MAX_HASH_LEN: usize = 48;

/// The hash of a suite, as the code below dispatches on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuiteHash {
    Sha256,
    Sha384,
}

impl SuiteHash {
    pub(crate) const fn algorithm(self) -> Algorithm {
        match self {
            Self::Sha256 => Algorithm::Sha256,
            Self::Sha384 => Algorithm::Sha384,
        }
    }

    pub(crate) const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

/// Runs `$body` with `$d` bound to the [`oxi_ssl_hash::Digest`] type of a
/// [`SuiteHash`].
macro_rules! with_suite_hash {
    ($hash:expr, $d:ident => $body:expr) => {
        match $hash {
            $crate::suite::SuiteHash::Sha256 => {
                type $d = oxi_ssl_hash::Sha256;
                $body
            }
            $crate::suite::SuiteHash::Sha384 => {
                type $d = oxi_ssl_hash::Sha384;
                $body
            }
        }
    };
}

pub(crate) use with_suite_hash;

impl CipherSuite {
    /// Every suite, in code point order.
    pub const ALL: &'static [CipherSuite] = &[
        Self::Aes128GcmSha256,
        Self::Aes256GcmSha384,
        Self::ChaCha20Poly1305Sha256,
        Self::Aes128CcmSha256,
        Self::Aes128Ccm8Sha256,
    ];

    /// The IANA code point, as the `cipher_suite` field of a ServerHello
    /// carries it.
    pub const fn code(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
            Self::Aes128CcmSha256 => 0x1304,
            Self::Aes128Ccm8Sha256 => 0x1305,
        }
    }

    /// The suite with IANA code point `code`, if it is one of these. A
    /// match, not a walk of [`ALL`](Self::ALL): the constant-time scan
    /// counts a table read through a pointer as secret, and a ticket's
    /// suite is read where the scan follows its plaintext.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            0x1304 => Some(Self::Aes128CcmSha256),
            0x1305 => Some(Self::Aes128Ccm8Sha256),
            _ => None,
        }
    }

    /// The IANA name, which is also the name the oracle prints and accepts
    /// in `-ciphersuites`, such as `TLS_AES_128_GCM_SHA256`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
            Self::Aes128CcmSha256 => "TLS_AES_128_CCM_SHA256",
            Self::Aes128Ccm8Sha256 => "TLS_AES_128_CCM_8_SHA256",
        }
    }

    /// The suite named `name`, spelled as [`CipherSuite::name`] gives it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|suite| suite.name() == name)
    }

    /// The hash of HKDF and the transcript.
    pub const fn hash(self) -> Algorithm {
        self.suite_hash().algorithm()
    }

    /// The hash output length in bytes, which is the length of every secret
    /// the key schedule derives under this suite.
    pub const fn hash_len(self) -> usize {
        self.suite_hash().output_len()
    }

    /// The record cipher.
    pub const fn aead(self) -> AeadAlgorithm {
        match self {
            Self::Aes128GcmSha256 => AeadAlgorithm::Aes128Gcm,
            Self::Aes256GcmSha384 => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305Sha256 => AeadAlgorithm::ChaCha20Poly1305,
            Self::Aes128CcmSha256 => AeadAlgorithm::Aes128Ccm,
            Self::Aes128Ccm8Sha256 => AeadAlgorithm::Aes128Ccm8,
        }
    }

    /// The traffic key length in bytes.
    pub const fn key_len(self) -> usize {
        self.aead().key_len()
    }

    /// The traffic IV length in bytes, which is 12 for every suite here.
    pub const fn iv_len(self) -> usize {
        IV_LEN
    }

    pub(crate) const fn suite_hash(self) -> SuiteHash {
        match self {
            Self::Aes128GcmSha256
            | Self::ChaCha20Poly1305Sha256
            | Self::Aes128CcmSha256
            | Self::Aes128Ccm8Sha256 => SuiteHash::Sha256,
            Self::Aes256GcmSha384 => SuiteHash::Sha384,
        }
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_hash::Algorithm;

    use super::{AeadAlgorithm, CipherSuite};

    #[test]
    fn code_points_are_the_iana_assignments() {
        let codes: Vec<u16> = CipherSuite::ALL.iter().map(|suite| suite.code()).collect();
        assert_eq!(codes, [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]);
    }

    #[test]
    fn code_points_and_names_round_trip() {
        for &suite in CipherSuite::ALL {
            assert_eq!(CipherSuite::from_code(suite.code()), Some(suite));
            assert_eq!(CipherSuite::from_name(suite.name()), Some(suite));
        }
    }

    #[test]
    fn unknown_code_points_and_names_are_refused() {
        for code in [0x0000, 0x1300, 0x1306, 0xc02f] {
            assert_eq!(CipherSuite::from_code(code), None, "{code:#06x}");
        }
        assert_eq!(CipherSuite::from_name("TLS_AES_128_CCM_8"), None);
        assert_eq!(CipherSuite::from_name("tls_aes_128_gcm_sha256"), None);
    }

    #[test]
    fn each_suite_knows_its_hash_aead_and_lengths() {
        let expected = [
            (Algorithm::Sha256, AeadAlgorithm::Aes128Gcm, 32, 16, 16),
            (Algorithm::Sha384, AeadAlgorithm::Aes256Gcm, 48, 32, 16),
            (
                Algorithm::Sha256,
                AeadAlgorithm::ChaCha20Poly1305,
                32,
                32,
                16,
            ),
            (Algorithm::Sha256, AeadAlgorithm::Aes128Ccm, 32, 16, 16),
            (Algorithm::Sha256, AeadAlgorithm::Aes128Ccm8, 32, 16, 8),
        ];
        assert_eq!(CipherSuite::ALL.len(), expected.len());
        for (&suite, (hash, aead, hash_len, key_len, tag_len)) in
            CipherSuite::ALL.iter().zip(expected)
        {
            assert_eq!(aead.tag_len(), tag_len, "{suite:?}");
            assert_eq!(suite.hash(), hash, "{suite:?}");
            assert_eq!(suite.aead(), aead, "{suite:?}");
            assert_eq!(suite.hash_len(), hash_len, "{suite:?}");
            assert_eq!(suite.hash_len(), suite.hash().output_len(), "{suite:?}");
            assert_eq!(suite.key_len(), key_len, "{suite:?}");
            assert_eq!(suite.iv_len(), 12, "{suite:?}");
        }
    }
}
