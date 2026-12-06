//! Signature schemes (RFC 9846 §4.3.3) as one registry, and the
//! CertificateVerify signatures each one makes and checks (§4.5.2).
//!
//! A scheme's row holds its code point, the oracle's name, the key it
//! needs, its digest (none for the schemes that sign the message itself),
//! whether it is RSASSA-PSS, and where TLS 1.3 allows it: in
//! CertificateVerify and certificates, or in certificates only
//! (`signature_algorithms_cert`). Signing and verifying read the row.

use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_hash::{Algorithm, Hasher};
use oxi_ssl_pkcs::{PrivateKey, PublicKey, RsaPssParameters};
use oxi_ssl_pkey::rsa::{PssParams, SaltLength};
use oxi_ssl_pkey::{ec, ml_dsa, slh_dsa};
use oxi_ssl_rand::Rng;

use crate::Error;

/// The key a signature scheme signs with.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemeKey {
    /// ECDSA on the named curve, or on any curve for the TLS 1.2-era
    /// `ecdsa_sha1`.
    Ecdsa(Option<ec::Curve>),
    /// Ed25519 (RFC 8032), signing the message itself.
    Ed25519,
    /// Ed448 (RFC 8032), signing the message itself.
    Ed448,
    /// An RSA key with the rsaEncryption identifier, signing with
    /// RSASSA-PSS, MGF1 with the same digest, and a salt as long as the
    /// digest (`rsa_pss_rsae_*`, §4.3.3).
    RsaPssRsae,
    /// An RSA key with the RSASSA-PSS identifier (`rsa_pss_pss_*`).
    RsaPssPss,
    /// An RSA key signing with PKCS #1 v1.5, which TLS 1.3 allows in
    /// certificates only.
    RsaPkcs1,
    /// ML-DSA (FIPS 204), pure, with an empty context
    /// (draft-ietf-tls-mldsa-06 §3.2).
    MlDsa(ml_dsa::ParameterSet),
    /// SLH-DSA (FIPS 205), pure, with an empty context
    /// (draft-reddy-tls-slhdsa-02 §3).
    SlhDsa(slh_dsa::ParameterSet),
    /// ECDSA on a brainpool curve for TLS 1.3 (RFC 8734): tier 3, named
    /// only.
    EcdsaBrainpool,
    /// SM2 with SM3 (RFC 8998): tier 4, named only.
    Sm2,
}

/// Where TLS 1.3 allows a scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemeUse {
    /// In CertificateVerify and in certificates.
    Handshake,
    /// In certificates only: `signature_algorithms_cert` names it, and a
    /// CertificateVerify never uses it (§4.3.3).
    CertificatesOnly,
}

struct Row {
    code: u16,
    name: &'static str,
    key: SchemeKey,
    digest: Option<Algorithm>,
    pss: bool,
    usage: SchemeUse,
}

/// Defines [`SignatureScheme`] and its rows from one table.
macro_rules! schemes {
    ($($(#[$doc:meta])* $variant:ident = $code:literal, $name:literal, $key:expr,
       $digest:expr, $pss:literal, $usage:ident;)*) => {
        /// A signature scheme (RFC 9846 §4.3.3): an entry of the IANA TLS
        /// SignatureScheme registry.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum SignatureScheme {
            $($(#[$doc])* $variant,)*
        }

        impl SignatureScheme {
            /// Every scheme, in code point order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            const fn row(self) -> Row {
                match self {
                    $(Self::$variant => Row {
                        code: $code,
                        name: $name,
                        key: $key,
                        digest: $digest,
                        pss: $pss,
                        usage: SchemeUse::$usage,
                    },)*
                }
            }
        }
    };
}

use Algorithm::{Sha1, Sha256, Sha384, Sha512};
use ec::Curve::{P256, P384, P521};
use ml_dsa::ParameterSet::{MlDsa44, MlDsa65, MlDsa87};
use slh_dsa::ParameterSet as Slh;

schemes! {
    /// `rsa_pkcs1_sha1` (0x0201), certificates only.
    RsaPkcs1Sha1 = 0x0201, "rsa_pkcs1_sha1", SchemeKey::RsaPkcs1, Some(Sha1), false, CertificatesOnly;
    /// `ecdsa_sha1` (0x0203), certificates only.
    EcdsaSha1 = 0x0203, "ecdsa_sha1", SchemeKey::Ecdsa(None), Some(Sha1), false, CertificatesOnly;
    /// `rsa_pkcs1_sha256` (0x0401), certificates only.
    RsaPkcs1Sha256 = 0x0401, "rsa_pkcs1_sha256", SchemeKey::RsaPkcs1, Some(Sha256), false, CertificatesOnly;
    /// `ecdsa_secp256r1_sha256` (0x0403).
    EcdsaSecp256r1Sha256 = 0x0403, "ecdsa_secp256r1_sha256", SchemeKey::Ecdsa(Some(P256)), Some(Sha256), false, Handshake;
    /// `rsa_pkcs1_sha384` (0x0501), certificates only.
    RsaPkcs1Sha384 = 0x0501, "rsa_pkcs1_sha384", SchemeKey::RsaPkcs1, Some(Sha384), false, CertificatesOnly;
    /// `ecdsa_secp384r1_sha384` (0x0503).
    EcdsaSecp384r1Sha384 = 0x0503, "ecdsa_secp384r1_sha384", SchemeKey::Ecdsa(Some(P384)), Some(Sha384), false, Handshake;
    /// `rsa_pkcs1_sha512` (0x0601), certificates only.
    RsaPkcs1Sha512 = 0x0601, "rsa_pkcs1_sha512", SchemeKey::RsaPkcs1, Some(Sha512), false, CertificatesOnly;
    /// `ecdsa_secp521r1_sha512` (0x0603).
    EcdsaSecp521r1Sha512 = 0x0603, "ecdsa_secp521r1_sha512", SchemeKey::Ecdsa(Some(P521)), Some(Sha512), false, Handshake;
    /// `sm2sig_sm3` (0x0708), tier 4.
    Sm2SigSm3 = 0x0708, "sm2sig_sm3", SchemeKey::Sm2, None, false, Handshake;
    /// `rsa_pss_rsae_sha256` (0x0804).
    RsaPssRsaeSha256 = 0x0804, "rsa_pss_rsae_sha256", SchemeKey::RsaPssRsae, Some(Sha256), true, Handshake;
    /// `rsa_pss_rsae_sha384` (0x0805).
    RsaPssRsaeSha384 = 0x0805, "rsa_pss_rsae_sha384", SchemeKey::RsaPssRsae, Some(Sha384), true, Handshake;
    /// `rsa_pss_rsae_sha512` (0x0806).
    RsaPssRsaeSha512 = 0x0806, "rsa_pss_rsae_sha512", SchemeKey::RsaPssRsae, Some(Sha512), true, Handshake;
    /// `ed25519` (0x0807).
    Ed25519 = 0x0807, "ed25519", SchemeKey::Ed25519, None, false, Handshake;
    /// `ed448` (0x0808).
    Ed448 = 0x0808, "ed448", SchemeKey::Ed448, None, false, Handshake;
    /// `rsa_pss_pss_sha256` (0x0809).
    RsaPssPssSha256 = 0x0809, "rsa_pss_pss_sha256", SchemeKey::RsaPssPss, Some(Sha256), true, Handshake;
    /// `rsa_pss_pss_sha384` (0x080a).
    RsaPssPssSha384 = 0x080a, "rsa_pss_pss_sha384", SchemeKey::RsaPssPss, Some(Sha384), true, Handshake;
    /// `rsa_pss_pss_sha512` (0x080b).
    RsaPssPssSha512 = 0x080b, "rsa_pss_pss_sha512", SchemeKey::RsaPssPss, Some(Sha512), true, Handshake;
    /// `ecdsa_brainpoolP256r1tls13_sha256` (0x081a), tier 3.
    EcdsaBrainpoolP256r1Tls13Sha256 = 0x081a, "ecdsa_brainpoolP256r1tls13_sha256", SchemeKey::EcdsaBrainpool, Some(Sha256), false, Handshake;
    /// `ecdsa_brainpoolP384r1tls13_sha384` (0x081b), tier 3.
    EcdsaBrainpoolP384r1Tls13Sha384 = 0x081b, "ecdsa_brainpoolP384r1tls13_sha384", SchemeKey::EcdsaBrainpool, Some(Sha384), false, Handshake;
    /// `ecdsa_brainpoolP512r1tls13_sha512` (0x081c), tier 3.
    EcdsaBrainpoolP512r1Tls13Sha512 = 0x081c, "ecdsa_brainpoolP512r1tls13_sha512", SchemeKey::EcdsaBrainpool, Some(Sha512), false, Handshake;
    /// `mldsa44` (0x0904).
    MlDsa44 = 0x0904, "mldsa44", SchemeKey::MlDsa(MlDsa44), None, false, Handshake;
    /// `mldsa65` (0x0905).
    MlDsa65 = 0x0905, "mldsa65", SchemeKey::MlDsa(MlDsa65), None, false, Handshake;
    /// `mldsa87` (0x0906).
    MlDsa87 = 0x0906, "mldsa87", SchemeKey::MlDsa(MlDsa87), None, false, Handshake;
    /// `slhdsa_sha2_128s` (0x0911).
    SlhDsaSha2_128s = 0x0911, "slhdsa_sha2_128s", SchemeKey::SlhDsa(Slh::Sha2_128s), None, false, Handshake;
    /// `slhdsa_sha2_128f` (0x0912).
    SlhDsaSha2_128f = 0x0912, "slhdsa_sha2_128f", SchemeKey::SlhDsa(Slh::Sha2_128f), None, false, Handshake;
    /// `slhdsa_sha2_192s` (0x0913).
    SlhDsaSha2_192s = 0x0913, "slhdsa_sha2_192s", SchemeKey::SlhDsa(Slh::Sha2_192s), None, false, Handshake;
    /// `slhdsa_sha2_192f` (0x0914).
    SlhDsaSha2_192f = 0x0914, "slhdsa_sha2_192f", SchemeKey::SlhDsa(Slh::Sha2_192f), None, false, Handshake;
    /// `slhdsa_sha2_256s` (0x0915).
    SlhDsaSha2_256s = 0x0915, "slhdsa_sha2_256s", SchemeKey::SlhDsa(Slh::Sha2_256s), None, false, Handshake;
    /// `slhdsa_sha2_256f` (0x0916).
    SlhDsaSha2_256f = 0x0916, "slhdsa_sha2_256f", SchemeKey::SlhDsa(Slh::Sha2_256f), None, false, Handshake;
    /// `slhdsa_shake_128s` (0x0917).
    SlhDsaShake128s = 0x0917, "slhdsa_shake_128s", SchemeKey::SlhDsa(Slh::Shake128s), None, false, Handshake;
    /// `slhdsa_shake_128f` (0x0918).
    SlhDsaShake128f = 0x0918, "slhdsa_shake_128f", SchemeKey::SlhDsa(Slh::Shake128f), None, false, Handshake;
    /// `slhdsa_shake_192s` (0x0919).
    SlhDsaShake192s = 0x0919, "slhdsa_shake_192s", SchemeKey::SlhDsa(Slh::Shake192s), None, false, Handshake;
    /// `slhdsa_shake_192f` (0x091a).
    SlhDsaShake192f = 0x091a, "slhdsa_shake_192f", SchemeKey::SlhDsa(Slh::Shake192f), None, false, Handshake;
    /// `slhdsa_shake_256s` (0x091b).
    SlhDsaShake256s = 0x091b, "slhdsa_shake_256s", SchemeKey::SlhDsa(Slh::Shake256s), None, false, Handshake;
    /// `slhdsa_shake_256f` (0x091c).
    SlhDsaShake256f = 0x091c, "slhdsa_shake_256f", SchemeKey::SlhDsa(Slh::Shake256f), None, false, Handshake;
}

/// The prefix of the content a CertificateVerify signs: 64 spaces (§4.5.2).
const CONTENT_PAD: [u8; 64] = [0x20; 64];

/// Which side signs a CertificateVerify, which picks its context string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signer {
    Server,
    Client,
}

/// The content a CertificateVerify signs (§4.5.2): 64 spaces, the context
/// string, a zero byte, and the transcript hash.
pub(crate) fn certificate_verify_content(signer: Signer, transcript_hash: &[u8]) -> Vec<u8> {
    let context: &[u8] = match signer {
        Signer::Server => b"TLS 1.3, server CertificateVerify",
        Signer::Client => b"TLS 1.3, client CertificateVerify",
    };
    let mut content = Vec::with_capacity(64 + context.len() + 1 + transcript_hash.len());
    content.extend_from_slice(&CONTENT_PAD);
    content.extend_from_slice(context);
    content.push(0);
    content.extend_from_slice(transcript_hash);
    content
}

impl SignatureScheme {
    /// The IANA code point.
    pub const fn code(self) -> u16 {
        self.row().code
    }

    /// The scheme with code point `code`, if the registry names it.
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|scheme| scheme.code() == code)
    }

    /// The IANA name, which is also the name the oracle prints and accepts
    /// in `-sigalgs`, such as `mldsa65`.
    pub const fn name(self) -> &'static str {
        self.row().name
    }

    /// The scheme named `name`, spelled as [`SignatureScheme::name`] gives
    /// it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|scheme| scheme.name() == name)
    }

    /// The key the scheme signs with.
    pub const fn key(self) -> SchemeKey {
        self.row().key
    }

    /// The digest the scheme hashes the message with, or `None` when it
    /// signs the message itself (EdDSA, ML-DSA, SLH-DSA).
    pub const fn digest(self) -> Option<Algorithm> {
        self.row().digest
    }

    /// Whether the scheme is RSASSA-PSS.
    pub const fn is_pss(self) -> bool {
        self.row().pss
    }

    /// Where TLS 1.3 allows the scheme.
    pub const fn usage(self) -> SchemeUse {
        self.row().usage
    }

    /// Whether this crate signs and verifies CertificateVerify messages
    /// with the scheme: every `Handshake` row but the tier 3 and 4 ones.
    pub const fn is_supported(self) -> bool {
        matches!(self.usage(), SchemeUse::Handshake)
            && matches!(
                self.key(),
                SchemeKey::Ecdsa(Some(_))
                    | SchemeKey::Ed25519
                    | SchemeKey::Ed448
                    | SchemeKey::RsaPssRsae
                    | SchemeKey::RsaPssPss
                    | SchemeKey::MlDsa(_)
                    | SchemeKey::SlhDsa(_)
            )
    }

    /// Whether this crate signs and verifies TLS 1.2 handshake signatures
    /// (ServerKeyExchange and CertificateVerify) with the scheme: ECDSA
    /// with SHA-256, SHA-384, or SHA-512, which TLS 1.2 ties to no curve
    /// (RFC 5246 §7.4.1.4.1); Ed25519 and Ed448 (RFC 8422 §5.1.3); the six
    /// RSASSA-PSS schemes (RFC 9846 §4.3.3); and `rsa_pkcs1_sha256`,
    /// `_sha384`, and `_sha512`. The SHA-1 schemes are refused, as OpenSSL
    /// 4.1.1's default security level 2 refuses them
    /// (SSL_CTX_set_security_level(3)); ML-DSA and SLH-DSA are TLS 1.3
    /// only.
    pub const fn is_supported_tls12(self) -> bool {
        match self.key() {
            SchemeKey::Ecdsa(Some(_))
            | SchemeKey::Ed25519
            | SchemeKey::Ed448
            | SchemeKey::RsaPssRsae
            | SchemeKey::RsaPssPss => true,
            SchemeKey::RsaPkcs1 => !matches!(self.digest(), Some(Sha1)),
            _ => false,
        }
    }

    /// Whether `key` signs with this scheme in TLS 1.2: an ECDSA scheme
    /// takes an EC key on any curve, `rsa_pkcs1_*` an RSA key under
    /// rsaEncryption, and every other scheme the key it takes in TLS 1.3.
    pub(crate) fn fits_tls12(self, key: &PublicKey) -> bool {
        match (self.key(), key) {
            (SchemeKey::Ecdsa(Some(_)), PublicKey::Ec { .. })
            | (SchemeKey::RsaPkcs1, PublicKey::Rsa(_)) => true,
            (SchemeKey::Ecdsa(_) | SchemeKey::RsaPkcs1, _) => false,
            _ => self.fits(key),
        }
    }

    /// [`fits_tls12`](SignatureScheme::fits_tls12) for a private key.
    pub(crate) fn fits_private_tls12(self, key: &PrivateKey) -> bool {
        match (self.key(), key) {
            (SchemeKey::Ecdsa(Some(_)), PrivateKey::Ec { .. })
            | (SchemeKey::RsaPkcs1, PrivateKey::Rsa(_)) => true,
            (SchemeKey::Ecdsa(_) | SchemeKey::RsaPkcs1, _) => false,
            _ => self.fits_private(key),
        }
    }

    /// Signs `message` with `key` under this scheme as TLS 1.2 does: as
    /// [`sign`](SignatureScheme::sign), with ECDSA on any curve and
    /// RSASSA-PKCS1-v1_5 over the scheme's digest.
    ///
    /// # Errors
    ///
    /// As for [`sign`](SignatureScheme::sign), for the TLS 1.2 schemes.
    pub(crate) fn sign_tls12(
        self,
        key: &PrivateKey,
        message: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        if !self.is_supported_tls12() || !self.fits_private_tls12(key) {
            return Err(Error::UnsupportedKey);
        }
        let mut rng = rng;
        match key {
            PrivateKey::Rsa(rsa) if self.key() == SchemeKey::RsaPkcs1 => {
                let digest = self.hash(message)?;
                let algorithm = self.digest().ok_or(Error::UnsupportedKey)?;
                rsa.sign_pkcs1v15(algorithm, &digest, &mut rng)
                    .map_err(|_| Error::Random)
            }
            _ => self.sign_unchecked(key, message, rng),
        }
    }

    /// Checks a TLS 1.2 signature, as [`sign_tls12`](SignatureScheme::sign_tls12)
    /// makes it.
    ///
    /// # Errors
    ///
    /// As for [`verify`](SignatureScheme::verify).
    pub(crate) fn verify_tls12(
        self,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if !self.is_supported_tls12() {
            return Err(Error::UnsupportedCertificate);
        }
        if !self.fits_tls12(key) {
            return Err(Error::UnofferedSignatureScheme);
        }
        match key {
            PublicKey::Rsa(rsa) if self.key() == SchemeKey::RsaPkcs1 => {
                let digest = self.hash(message)?;
                let algorithm = self.digest().ok_or(Error::UnsupportedKey)?;
                rsa.verify_pkcs1v15(algorithm, &digest, signature)
                    .map_err(|_| Error::BadSignature)
            }
            _ => self.verify_unchecked(key, message, signature),
        }
    }

    /// The first CertificateVerify scheme, in code point order, a
    /// certificate's public key signs with, or `None` for a key no
    /// supported scheme uses, such as an ML-KEM key. An RSA key signs with
    /// three, one per digest.
    pub fn for_public_key(key: &PublicKey) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|scheme| scheme.is_supported() && scheme.fits(key))
    }

    /// The first CertificateVerify scheme a private key signs with; see
    /// [`SignatureScheme::for_public_key`].
    pub fn for_private_key(key: &PrivateKey) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|scheme| scheme.is_supported() && scheme.fits_private(key))
    }

    /// Whether `key` is the private key this scheme signs with, read from
    /// the key without deriving its public half.
    pub(crate) fn fits_private(self, key: &PrivateKey) -> bool {
        match (self.key(), key) {
            (SchemeKey::Ecdsa(Some(curve)), PrivateKey::Ec { key, .. }) => key.curve() == curve,
            (SchemeKey::Ecdsa(None), PrivateKey::Ec { .. })
            | (SchemeKey::Ed25519, PrivateKey::Ed25519(_))
            | (SchemeKey::Ed448, PrivateKey::Ed448(_))
            | (SchemeKey::RsaPssRsae, PrivateKey::Rsa(_)) => true,
            (SchemeKey::RsaPssPss, PrivateKey::RsaPss { parameters, .. }) => {
                self.pss_parameters_allow(parameters.as_ref())
            }
            (SchemeKey::MlDsa(set), PrivateKey::MlDsa(key)) => key.parameter_set() == set,
            (SchemeKey::SlhDsa(set), PrivateKey::SlhDsa(key)) => key.parameter_set() == set,
            _ => false,
        }
    }

    /// Whether `key` is the key this scheme signs with: the family, the
    /// curve, and the parameter set all match. An `rsa_pss_rsae_*` scheme
    /// takes a key under `rsaEncryption`, an `rsa_pss_pss_*` one a key
    /// under RSASSA-PSS whose parameters, if it has any, name the scheme's
    /// digest for both the message and MGF1 and a salt no longer than the
    /// digest (§4.3.3, RFC 4055).
    pub fn fits(self, key: &PublicKey) -> bool {
        match (self.key(), key) {
            (SchemeKey::Ecdsa(Some(curve)), PublicKey::Ec { key, .. }) => key.curve() == curve,
            (SchemeKey::Ecdsa(None), PublicKey::Ec { .. })
            | (SchemeKey::Ed25519, PublicKey::Ed25519(_))
            | (SchemeKey::Ed448, PublicKey::Ed448(_))
            | (SchemeKey::RsaPssRsae, PublicKey::Rsa(_)) => true,
            (SchemeKey::RsaPssPss, PublicKey::RsaPss { parameters, .. }) => {
                self.pss_parameters_allow(parameters.as_ref())
            }
            (SchemeKey::MlDsa(set), PublicKey::MlDsa(key)) => key.parameter_set() == set,
            (SchemeKey::SlhDsa(set), PublicKey::SlhDsa(key)) => key.parameter_set() == set,
            _ => false,
        }
    }

    /// Whether an RSASSA-PSS key's parameters allow this scheme.
    fn pss_parameters_allow(self, parameters: Option<&RsaPssParameters>) -> bool {
        let Some(digest) = self.digest() else {
            return false;
        };
        parameters.is_none_or(|parameters| {
            parameters.digest() == digest
                && parameters.mgf1_digest() == digest
                && parameters.salt_length() <= digest.output_len() as u64
        })
    }

    /// The RSASSA-PSS settings of TLS 1.3 (§4.3.3): MGF1 with the scheme's
    /// digest, and a salt as long as the digest.
    fn pss(self) -> Result<PssParams, Error> {
        let digest = self.digest().ok_or(Error::UnsupportedKey)?;
        Ok(PssParams::new(digest)
            .with_mgf1_digest(digest)
            .with_salt_length(SaltLength::Digest))
    }

    /// Signs `message` with `key` under this scheme: ECDSA over the
    /// scheme's digest with a fresh nonce, RSASSA-PSS over the digest with
    /// a fresh salt as long as it, EdDSA over the message, and hedged
    /// ML-DSA and SLH-DSA over the message with an empty context.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedKey`] for a scheme this crate does not sign with
    /// (the certificate-only and tier 3 and 4 rows) and for a key the
    /// scheme does not use, and [`Error::Random`] when signing fails, which only a failing
    /// generator causes.
    pub(crate) fn sign(
        self,
        key: &PrivateKey,
        message: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        if !self.is_supported() || !self.fits_private(key) {
            return Err(Error::UnsupportedKey);
        }
        self.sign_unchecked(key, message, rng)
    }

    /// Signs with a key whose fit the caller checked.
    fn sign_unchecked(
        self,
        key: &PrivateKey,
        message: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<Vec<u8>, Error> {
        let mut rng = rng;
        let signed = match key {
            PrivateKey::Ec { key, .. } => {
                let digest = self.hash(message)?;
                key.sign_digest(&digest, &mut rng)
                    .map(|signature| signature.to_der())
                    .ok()
            }
            PrivateKey::Ed25519(key) => Some(key.sign(message).to_vec()),
            PrivateKey::Ed448(key) => Some(key.sign(message).to_vec()),
            PrivateKey::Rsa(key) | PrivateKey::RsaPss { key, .. } => {
                let digest = self.hash(message)?;
                key.sign_pss(&self.pss()?, &digest, &mut rng).ok()
            }
            PrivateKey::MlDsa(key) => key.sign(message, &[], &mut rng).ok(),
            PrivateKey::SlhDsa(key) => key.sign(message, &[], &mut rng).ok(),
            _ => return Err(Error::UnsupportedKey),
        };
        signed.ok_or(Error::Random)
    }

    /// Checks `signature` over `message` with `key` under this scheme.
    ///
    /// # Errors
    ///
    /// [`Error::UnofferedSignatureScheme`] when the key is not one this
    /// scheme uses, [`Error::UnsupportedCertificate`] for a scheme this
    /// crate does not verify, and [`Error::BadSignature`] when the
    /// signature does not verify.
    pub(crate) fn verify(
        self,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        if !self.is_supported() {
            return Err(Error::UnsupportedCertificate);
        }
        if !self.fits(key) {
            return Err(Error::UnofferedSignatureScheme);
        }
        self.verify_unchecked(key, message, signature)
    }

    /// Verifies with a key whose fit the caller checked.
    fn verify_unchecked(
        self,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let valid = match key {
            PublicKey::Ec { key, .. } => {
                let digest = self.hash(message)?;
                ec::Signature::from_der(key.curve(), signature)
                    .and_then(|signature| key.verify_digest(&digest, &signature))
                    .is_ok()
            }
            PublicKey::Ed25519(key) => signature
                .try_into()
                .is_ok_and(|signature| key.verify(message, signature).is_ok()),
            PublicKey::Ed448(key) => signature
                .try_into()
                .is_ok_and(|signature| key.verify(message, signature).is_ok()),
            PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. } => {
                let digest = self.hash(message)?;
                key.verify_pss(&self.pss()?, &digest, signature).is_ok()
            }
            PublicKey::MlDsa(key) => key.verify(message, &[], signature).is_ok(),
            PublicKey::SlhDsa(key) => key.verify(message, &[], signature).is_ok(),
            _ => return Err(Error::UnofferedSignatureScheme),
        };
        if valid {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// The scheme's digest of `message`.
    fn hash(self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let algorithm = self.digest().ok_or(Error::UnsupportedKey)?;
        let mut hasher = Hasher::new(algorithm);
        hasher.update(message);
        let mut out = alloc::vec![0; algorithm.output_len()];
        hasher
            .finalize_into(&mut out)
            .map_err(|_| Error::UnsupportedKey)?;
        Ok(out)
    }
}

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::{SchemeKey, SchemeUse, SignatureScheme, Signer, certificate_verify_content};
    use crate::Error;
    use crate::test_support::TestRng;
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::{ec, ed448, ed25519, ml_dsa, slh_dsa};

    #[test]
    fn code_points_and_names_are_the_iana_registry() {
        let expected = [
            (0x0403, "ecdsa_secp256r1_sha256"),
            (0x0503, "ecdsa_secp384r1_sha384"),
            (0x0603, "ecdsa_secp521r1_sha512"),
            (0x0807, "ed25519"),
            (0x0808, "ed448"),
            (0x0804, "rsa_pss_rsae_sha256"),
            (0x080b, "rsa_pss_pss_sha512"),
            (0x0904, "mldsa44"),
            (0x0905, "mldsa65"),
            (0x0906, "mldsa87"),
            (0x0911, "slhdsa_sha2_128s"),
            (0x091c, "slhdsa_shake_256f"),
        ];
        for (code, name) in expected {
            let scheme = SignatureScheme::from_code(code).expect(name);
            assert_eq!(scheme.name(), name);
            assert_eq!(SignatureScheme::from_name(name), Some(scheme));
        }
    }

    #[test]
    fn twelve_slh_dsa_schemes_cover_every_parameter_set() {
        let sets: Vec<slh_dsa::ParameterSet> = SignatureScheme::ALL
            .iter()
            .filter_map(|scheme| match scheme.key() {
                SchemeKey::SlhDsa(set) => Some(set),
                _ => None,
            })
            .collect();
        assert_eq!(sets, slh_dsa::ParameterSet::ALL);
    }

    #[test]
    fn pkcs1_and_sha1_schemes_are_for_certificates_only() {
        for scheme in [
            SignatureScheme::RsaPkcs1Sha256,
            SignatureScheme::RsaPkcs1Sha1,
            SignatureScheme::EcdsaSha1,
        ] {
            assert_eq!(scheme.usage(), SchemeUse::CertificatesOnly);
            assert!(!scheme.is_supported());
        }
    }

    #[test]
    fn rsa_pss_schemes_refuse_a_key_of_another_family() {
        let key = PrivateKey::from(ed25519::SigningKey::from_seed(&[1; 32]));
        let mut rng = TestRng::new(1);
        for scheme in [
            SignatureScheme::RsaPssRsaeSha256,
            SignatureScheme::RsaPssPssSha384,
        ] {
            assert!(scheme.is_pss());
            assert!(scheme.is_supported());
            assert_eq!(
                scheme.sign(&key, b"m", &mut rng),
                Err(Error::UnsupportedKey)
            );
        }
    }

    /// One RSA-2048 key, made once: generating it is slow.
    fn rsa_key() -> oxi_ssl_pkey::rsa::RsaPrivateKey {
        use std::sync::OnceLock;
        static KEY: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
        let parts = KEY.get_or_init(|| {
            let key = oxi_ssl_pkey::rsa::RsaPrivateKey::generate(
                2048,
                &oxi_ssl_pkey::rsa::F4,
                &mut TestRng::new(9),
            )
            .expect("generates");
            vec![key.p().to_vec(), key.q().to_vec()]
        });
        oxi_ssl_pkey::rsa::RsaPrivateKey::from_primes(&parts[0], &parts[1], &oxi_ssl_pkey::rsa::F4)
            .expect("primes")
    }

    #[test]
    fn rsa_keys_sign_and_verify_every_rsa_pss_scheme() {
        let mut rng = TestRng::new(10);
        let rsae = PrivateKey::Rsa(rsa_key());
        let pss = PrivateKey::RsaPss {
            key: rsa_key(),
            parameters: None,
        };
        for (key, schemes) in [
            (
                &rsae,
                [
                    SignatureScheme::RsaPssRsaeSha256,
                    SignatureScheme::RsaPssRsaeSha384,
                    SignatureScheme::RsaPssRsaeSha512,
                ],
            ),
            (
                &pss,
                [
                    SignatureScheme::RsaPssPssSha256,
                    SignatureScheme::RsaPssPssSha384,
                    SignatureScheme::RsaPssPssSha512,
                ],
            ),
        ] {
            let public = key.public_key();
            for scheme in schemes {
                let signature = scheme.sign(key, b"content", &mut rng).expect("signs");
                assert_eq!(signature.len(), 256, "{scheme}");
                assert_eq!(
                    scheme.verify(&public, b"content", &signature),
                    Ok(()),
                    "{scheme}"
                );
                assert_eq!(
                    scheme.verify(&public, b"other", &signature),
                    Err(Error::BadSignature),
                    "{scheme}"
                );
            }
        }
        // rsae and pss keys do not stand in for each other.
        assert!(!SignatureScheme::RsaPssPssSha256.fits(&rsae.public_key()));
        assert!(!SignatureScheme::RsaPssRsaeSha256.fits(&pss.public_key()));
        // PKCS #1 v1.5 stays in certificates.
        assert!(!SignatureScheme::RsaPkcs1Sha256.is_supported());
    }

    #[test]
    fn an_rsa_pss_key_with_parameters_signs_only_with_their_digest() {
        let parameters = oxi_ssl_pkcs::RsaPssParameters::new(
            oxi_ssl_hash::Algorithm::Sha384,
            oxi_ssl_hash::Algorithm::Sha384,
            48,
        )
        .expect("parameters");
        let key = PrivateKey::RsaPss {
            key: rsa_key(),
            parameters: Some(parameters),
        };
        assert!(SignatureScheme::RsaPssPssSha384.fits(&key.public_key()));
        assert!(!SignatureScheme::RsaPssPssSha256.fits(&key.public_key()));
        assert!(!SignatureScheme::RsaPssPssSha512.fits(&key.public_key()));
        let long_salt = oxi_ssl_pkcs::RsaPssParameters::new(
            oxi_ssl_hash::Algorithm::Sha256,
            oxi_ssl_hash::Algorithm::Sha256,
            33,
        )
        .expect("parameters");
        let key = PrivateKey::RsaPss {
            key: rsa_key(),
            parameters: Some(long_salt),
        };
        assert!(!SignatureScheme::RsaPssPssSha256.fits(&key.public_key()));
    }

    #[test]
    fn content_is_padding_context_zero_and_hash() {
        for (signer, context) in [
            (Signer::Server, b"TLS 1.3, server CertificateVerify"),
            (Signer::Client, b"TLS 1.3, client CertificateVerify"),
        ] {
            let content = certificate_verify_content(signer, &[7; 32]);
            assert_eq!(&content[..64], &[0x20; 64]);
            assert_eq!(&content[64..97], context, "{signer:?}");
            assert_eq!(content[97], 0);
            assert_eq!(&content[98..], &[7; 32]);
        }
    }

    fn keys() -> Vec<PrivateKey> {
        let mut rng = TestRng::new(2);
        vec![
            PrivateKey::from(ec::PrivateKey::generate(ec::Curve::P256, &mut rng).expect("key")),
            PrivateKey::from(ec::PrivateKey::generate(ec::Curve::P384, &mut rng).expect("key")),
            PrivateKey::from(ec::PrivateKey::generate(ec::Curve::P521, &mut rng).expect("key")),
            PrivateKey::from(ed25519::SigningKey::from_seed(&[3; 32])),
            PrivateKey::from(ed448::SigningKey::from_seed(&[4; 57])),
            PrivateKey::from(ml_dsa::SigningKey::from_seed(
                ml_dsa::ParameterSet::MlDsa44,
                &[5; 32],
            )),
            PrivateKey::from(
                slh_dsa::SigningKey::generate(slh_dsa::ParameterSet::Shake128f, &mut rng)
                    .expect("key"),
            ),
        ]
    }

    #[test]
    fn every_supported_key_signs_and_verifies_under_its_scheme() {
        let mut rng = TestRng::new(3);
        for key in keys() {
            let scheme = SignatureScheme::for_private_key(&key).expect("a scheme");
            let public = key.public_key();
            let signature = scheme.sign(&key, b"content", &mut rng).expect("signs");
            assert_eq!(
                scheme.verify(&public, b"content", &signature),
                Ok(()),
                "{scheme}"
            );
            assert_eq!(
                scheme.verify(&public, b"other", &signature),
                Err(Error::BadSignature),
                "{scheme}"
            );
        }
    }

    #[test]
    fn a_scheme_refuses_a_key_of_another_curve_or_set() {
        let mut rng = TestRng::new(4);
        let p384 =
            PrivateKey::from(ec::PrivateKey::generate(ec::Curve::P384, &mut rng).expect("key"));
        assert!(!SignatureScheme::EcdsaSecp256r1Sha256.fits(&p384.public_key()));
        assert_eq!(
            SignatureScheme::EcdsaSecp256r1Sha256.verify(&p384.public_key(), b"m", &[0; 8]),
            Err(Error::UnofferedSignatureScheme)
        );
        let ml44 = PrivateKey::from(ml_dsa::SigningKey::from_seed(
            ml_dsa::ParameterSet::MlDsa44,
            &[6; 32],
        ));
        assert!(!SignatureScheme::MlDsa65.fits(&ml44.public_key()));
    }
}
