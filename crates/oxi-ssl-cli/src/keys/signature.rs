//! Signing and verifying with the keys the commands take, under the
//! parameters `pkeyutl -pkeyopt` and `dgst -sigopt` set
//! (EVP_SIGNATURE-ML-DSA(7), EVP_SIGNATURE-SLH-DSA(7)).
//!
//! ML-DSA and SLH-DSA sign M′ = `0 ‖ len(ctx) ‖ ctx ‖ M` by default, or M
//! itself with `message-encoding` off; ML-DSA can also sign a μ the caller
//! computed. Ed25519 and Ed448 sign the message as pure EdDSA, or as the
//! `instance` the caller names, with a context string where the instance
//! takes one (RFC 8032). ECDSA signs its input as a digest the caller
//! computed, with a random nonce or RFC 6979's, and the signature is DER. RSA signs its input as a digest
//! under PKCS#1 v1.5, PSS, or ANSI X9.31 (EVP_SIGNATURE-RSA(7)), or under
//! PKCS#1 v1.5 as raw data when no digest is set, as `RsaParams`
//! describes.

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey, RsaPssParameters};
use oxi_ssl::pkey::ec;
use oxi_ssl::pkey::rsa::{
    PssParams, RsaPrivateKey, RsaPublicKey, SaltLength, digest_info_prefix, x931_hash_id,
};
use oxi_ssl::rand::{Rng, SystemRng};
use zeroize::Zeroizing;

use super::{int_value, switch, text_or_hex, uint_value};

/// ML-DSA's signing randomness, in bytes.
const ML_DSA_RND_LEN: usize = 32;

/// The longest context string FIPS 204 and FIPS 205 allow.
const MAX_CONTEXT: usize = 255;

/// The settings of one signature.
#[derive(Debug, Default)]
pub struct SignatureParams {
    /// The context string, at most 255 bytes.
    context: Vec<u8>,
    deterministic: bool,
    /// The randomness to sign with, for tests: 32 bytes for ML-DSA, n for
    /// SLH-DSA. It wins over `deterministic`.
    entropy: Option<Zeroizing<Vec<u8>>>,
    /// `message-encoding` switched off: the input is M′ itself.
    raw: bool,
    /// ML-DSA only: the input is the 64-byte μ.
    mu: bool,
    /// Ed25519 and Ed448 only: the RFC 8032 variant to sign with.
    instance: EdInstance,
    /// RSA and RSA-PSS only.
    rsa: RsaParams,
    /// EC only.
    ec: EcParams,
}

/// How an EC key signs: its input is a digest, made by the command
/// (`-rawin`, `-digest`, `dgst`) or by the caller, of `digest`'s length
/// when one is set; the nonce is random, or RFC 6979's, which is derived
/// with the digest and so needs one set.
#[derive(Clone, Copy, Debug, Default)]
struct EcParams {
    digest: Option<Algorithm>,
    /// The command hashed the input with `digest`, so `digest` may only be
    /// set to the same one.
    prehashed: bool,
    /// `nonce-type:1`.
    deterministic: bool,
}

/// The padding an RSA signature uses, `rsa_padding_mode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Padding {
    /// PKCS#1 v1.5: over a DigestInfo when a digest is set, else over the
    /// input as it is.
    #[default]
    Pkcs1,
    /// RSASSA-PSS.
    Pss,
    /// None: the input is the whole block, as long as the modulus.
    None,
    /// ANSI X9.31, over a digest of SHA-1 or SHA-2 other than the
    /// truncated ones.
    X931,
}

/// How an RSA or RSA-PSS key signs. An RSA-PSS key signs with PSS only,
/// and one with restrictions defaults to them and refuses a digest or MGF1
/// hash other than its own and a salt below its minimum.
#[derive(Clone, Copy, Debug, Default)]
struct RsaParams {
    padding: Padding,
    /// The digest the input is the output of, `digest`, or the one the
    /// input was hashed with.
    digest: Option<Algorithm>,
    /// The input was hashed by the command (`-rawin`, `-digest`, `dgst`),
    /// so `digest` cannot be set.
    prehashed: bool,
    salt: Option<SaltLength>,
    mgf1: Option<Algorithm>,
    /// The key is RSA or RSA-PSS.
    rsa_key: bool,
    /// The key is RSA-PSS.
    pss_key: bool,
    restrictions: Option<RsaPssParameters>,
    /// The parameters are for verifying, which takes `auto` salt lengths
    /// on a restricted key.
    verifying: bool,
    /// The parameters are for `-verifyrecover`, which refuses PSS.
    recovering: bool,
}

/// The EdDSA variants of RFC 8032, which `instance` picks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum EdInstance {
    /// Ed25519 or Ed448. Ed25519 then takes no context; Ed448 does.
    #[default]
    Pure,
    /// Ed25519ctx, whose context must not be empty.
    Context,
    /// Ed25519ph or Ed448ph: the signature of the message's hash.
    Prehash,
}

impl SignatureParams {
    /// The settings a signature with `key` starts from, for signing or for
    /// `verifying`: an RSA-PSS key's restrictions, if it has any, its digest
    /// and its MGF1 hash, which may differ (SHA-1 unless the key names
    /// another).
    pub fn for_key(key: &PublicKey, verifying: bool) -> Self {
        let mut params = Self::default();
        params.rsa.verifying = verifying;
        params.rsa.rsa_key = matches!(key, PublicKey::Rsa(_) | PublicKey::RsaPss { .. });
        if let PublicKey::RsaPss { parameters, .. } = key {
            params.rsa.padding = Padding::Pss;
            params.rsa.pss_key = true;
            params.rsa.restrictions = *parameters;
            params.rsa.digest = parameters.map(|restricted| restricted.digest());
            params.rsa.mgf1 = parameters.map(|restricted| restricted.mgf1_digest());
        }
        params
    }

    /// The settings `-verifyrecover` starts from with `key`: those of
    /// verifying, and PSS refused, which recovers nothing.
    pub fn for_recovery(key: &PublicKey) -> Self {
        let mut params = Self::for_key(key, true);
        params.rsa.recovering = true;
        params
    }

    /// The digest `-rawin` hashes an RSA key's input with when `-digest`
    /// names none: SHA-256, or the digest an RSA-PSS key is restricted to.
    pub fn default_digest(&self) -> Algorithm {
        self.rsa
            .restrictions
            .map_or(Algorithm::Sha256, |restricted| restricted.digest())
    }

    /// Records that the command hashed the input with `digest`, so an RSA
    /// or EC key signs the digest and the `digest` parameter cannot name
    /// another. `None` for an XOF, when the key is an RSA key and RSA does
    /// not sign `digest`, or an RSA-PSS key restricted to another digest,
    /// which the oracle refuses as it sets up the signature.
    #[must_use]
    pub fn prehashed(&mut self, digest: Algorithm) -> Option<()> {
        if digest.is_xof()
            || (self.rsa.rsa_key && !rsa_signs(digest))
            || self.rsa.restrictions.is_some_and(|r| r.digest() != digest)
        {
            return None;
        }
        if self.rsa.rsa_key {
            self.rsa.digest = Some(digest);
            self.rsa.prehashed = true;
        } else {
            self.ec.digest = Some(digest);
            self.ec.prehashed = true;
        }
        Some(())
    }

    /// Sets the parameter `name` to `value` for a key of `algorithm`, by
    /// the oracle's rules. `None` for a name or value it does not take,
    /// which the oracle refuses when the parameter is set.
    pub fn set(&mut self, algorithm: KeyAlgorithm, name: &[u8], value: &[u8]) -> Option<()> {
        let (entropy_len, ml_dsa) = match algorithm {
            KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss => return self.rsa.set(name, value),
            KeyAlgorithm::Ec => return self.ec.set(name, value),
            KeyAlgorithm::MlDsa(_) => (ML_DSA_RND_LEN, true),
            KeyAlgorithm::SlhDsa(set) => (set.n(), false),
            KeyAlgorithm::Ed25519 | KeyAlgorithm::Ed448 => {
                return self.set_eddsa(algorithm == KeyAlgorithm::Ed448, name, value);
            }
            _ => return None,
        };
        match name {
            b"deterministic" => {
                let value = int_value(value)?;
                // ML-DSA turns deterministic signing on for 1 alone.
                self.deterministic = if ml_dsa { value == 1 } else { switch(value) };
            }
            b"test-entropy" | b"hextest-entropy" => {
                let entropy = text_or_hex(name == b"hextest-entropy", value)?;
                if entropy.len() != entropy_len {
                    return None;
                }
                self.entropy = Some(entropy);
            }
            b"context-string" | b"hexcontext-string" => self.set_context(name, value)?,
            b"message-encoding" => self.raw = !switch(int_value(value)?),
            b"mu" if ml_dsa => self.mu = switch(int_value(value)?),
            _ => return None,
        }
        Some(())
    }

    /// The parameters an Ed25519 or Ed448 key takes: `instance`, any of the
    /// five variant names in any case, where the other curve's names mean
    /// the pure variant, and the context string.
    fn set_eddsa(&mut self, ed448: bool, name: &[u8], value: &[u8]) -> Option<()> {
        match name {
            b"instance" => {
                let variant = value.to_ascii_lowercase();
                self.instance = match (variant.as_slice(), ed448) {
                    (b"ed25519ctx", false) => EdInstance::Context,
                    (b"ed25519ph", false) | (b"ed448ph", true) => EdInstance::Prehash,
                    (b"ed25519" | b"ed25519ctx" | b"ed25519ph" | b"ed448" | b"ed448ph", _) => {
                        EdInstance::Pure
                    }
                    _ => return None,
                };
            }
            b"context-string" | b"hexcontext-string" => self.set_context(name, value)?,
            _ => return None,
        }
        Some(())
    }

    /// Sets the context from `context-string` or `hexcontext-string`; it
    /// may be at most 255 bytes.
    fn set_context(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        let context = text_or_hex(name == b"hexcontext-string", value)?;
        if context.len() > MAX_CONTEXT {
            return None;
        }
        self.context = context.to_vec();
        Some(())
    }

    /// M′, the string ML-DSA and SLH-DSA sign: `0 ‖ len(ctx) ‖ ctx ‖ M`, or
    /// M itself with message encoding off.
    fn encode(&self, message: &[u8]) -> Vec<u8> {
        if self.raw {
            return message.to_vec();
        }
        let mut encoded = Vec::with_capacity(2 + self.context.len() + message.len());
        encoded.push(0);
        // `set` keeps the context to at most 255 bytes.
        encoded.push(u8::try_from(self.context.len()).unwrap_or(u8::MAX));
        encoded.extend_from_slice(&self.context);
        encoded.extend_from_slice(message);
        encoded
    }
}

impl EcParams {
    /// Sets an ECDSA signature parameter: `digest`, any digest but an XOF,
    /// the same one again when the command hashed the input, or
    /// `nonce-type`, an unsigned integer, 1 for RFC 6979's nonce and any
    /// other value for a random one.
    fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        match name {
            b"digest" => {
                let digest = std::str::from_utf8(value)
                    .ok()
                    .and_then(Algorithm::from_name)
                    .filter(|digest| !digest.is_xof())?;
                if self.prehashed && self.digest != Some(digest) {
                    return None;
                }
                self.digest = Some(digest);
            }
            b"nonce-type" => self.deterministic = uint_value(value)? == 1,
            _ => return None,
        }
        Some(())
    }

    /// Whether `input` fits the digest set, if any.
    fn fits(&self, input: &[u8]) -> bool {
        self.digest
            .is_none_or(|digest| digest.output_len() == input.len())
    }
}

impl RsaParams {
    /// Sets an RSA signature parameter, by the oracle's rules. The PSS
    /// parameters need PSS padding set first, `x931` a digest it signs,
    /// which stays one it signs, and a padding the oracle does not sign
    /// with is taken and ignored. PSS sets SHA-1 as the digest when none is
    /// set, and no padding (`none`) takes no digest, so `none` is refused
    /// once a digest is set or PSS was, and `digest` once `none` is.
    fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        let digest = || {
            std::str::from_utf8(value)
                .ok()
                .and_then(Algorithm::from_name)
                .filter(|&digest| rsa_signs(digest))
        };
        match name {
            b"digest" => {
                let digest = digest()?;
                let restricted = self.restrictions.map(|r| r.digest());
                if self.prehashed
                    || self.padding == Padding::None
                    || restricted.is_some_and(|r| r != digest)
                    || (self.padding == Padding::X931 && x931_hash_id(digest).is_none())
                {
                    return None;
                }
                self.digest = Some(digest);
            }
            b"rsa_padding_mode" => match value {
                b"pss" if self.recovering => return None,
                b"pss" => {
                    self.padding = Padding::Pss;
                    self.digest.get_or_insert(Algorithm::Sha1);
                }
                b"pkcs1" if !self.pss_key => self.padding = Padding::Pkcs1,
                b"none" if !self.pss_key && self.digest.is_none() => self.padding = Padding::None,
                b"x931" if !self.pss_key && self.digest.and_then(x931_hash_id).is_some() => {
                    self.padding = Padding::X931;
                }
                b"pkcs1" | b"none" | b"x931" => return None,
                _ => {}
            },
            b"rsa_pss_saltlen" if self.padding == Padding::Pss => {
                let salt = salt_length(value)?;
                if let Some(restricted) = self.restrictions {
                    let floor = restricted.salt_length();
                    let refused = match salt {
                        SaltLength::Exact(len) => u64::try_from(len).is_ok_and(|len| len < floor),
                        SaltLength::Auto | SaltLength::AutoDigestMax => !self.verifying,
                        SaltLength::Digest | SaltLength::Max => false,
                    };
                    if refused {
                        return None;
                    }
                }
                self.salt = Some(salt);
            }
            b"rsa_mgf1_md" if self.padding == Padding::Pss => {
                let mgf1 = digest()?;
                if self.restrictions.is_some_and(|r| r.mgf1_digest() != mgf1) {
                    return None;
                }
                self.mgf1 = Some(mgf1);
            }
            _ => return None,
        }
        Some(())
    }

    /// The PSS parameters, or `None` without a digest. A key with
    /// restrictions signs and verifies with its minimum salt length unless
    /// another is set; otherwise signing takes the digest's length, or
    /// less on a key too short for it, and verifying takes any.
    fn pss(&self) -> Option<PssParams> {
        let digest = self.digest?;
        let salt = self.salt.unwrap_or(match self.restrictions {
            Some(restricted) => SaltLength::Exact(usize::try_from(restricted.salt_length()).ok()?),
            None if self.verifying => SaltLength::Auto,
            None => SaltLength::AutoDigestMax,
        });
        Some(
            PssParams::new(digest)
                .with_mgf1_digest(self.mgf1.unwrap_or(digest))
                .with_salt_length(salt),
        )
    }
}

/// What a certificate or request signature (`req` and `x509 -sigopt`) takes
/// from a key's parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Certifying {
    /// The key's one signature algorithm; deterministic is RFC 6979's
    /// nonce, ML-DSA's zero randomness, or SLH-DSA's none added.
    Signs {
        /// Whether the signature is deterministic.
        deterministic: bool,
    },
    /// RSASSA-PSS (RFC 4055 section 3.1), its salt length settled for the
    /// key.
    Pss {
        /// The message digest.
        digest: Algorithm,
        /// MGF1's digest.
        mgf1: Algorithm,
        /// The salt length in bytes.
        salt: usize,
    },
    /// A signature the oracle does not make either: no padding or ANSI
    /// X9.31, a μ, pure Ed25519 with a context string, or a salt longer
    /// than the key holds.
    Fails,
    /// One the oracle makes but no certificate signature algorithm names:
    /// Ed25519 and Ed448 with a context or as a prehash variant (RFC 8410
    /// section 3), and ML-DSA and SLH-DSA with a context, without message
    /// encoding, or with test randomness (RFC 9881 and RFC 9909 sign with
    /// the empty context and the pure variant).
    Unlisted,
}

impl SignatureParams {
    /// How a certificate or request signed by `key` under these
    /// parameters is made.
    pub fn certifying(&self, key: &PrivateKey) -> Certifying {
        match key {
            PrivateKey::Rsa(rsa) | PrivateKey::RsaPss { key: rsa, .. } => match self.rsa.padding {
                Padding::Pkcs1 => Certifying::Signs {
                    deterministic: false,
                },
                Padding::Pss => self.rsa.certifying_pss(rsa),
                Padding::None | Padding::X931 => Certifying::Fails,
            },
            PrivateKey::Ec { .. } => Certifying::Signs {
                deterministic: self.ec.deterministic,
            },
            PrivateKey::Ed25519(_) | PrivateKey::Ed448(_) => {
                let ed25519 = matches!(key, PrivateKey::Ed25519(_));
                match (self.instance, self.context.is_empty()) {
                    (EdInstance::Pure, true) => Certifying::Signs {
                        deterministic: false,
                    },
                    (EdInstance::Pure, false) if ed25519 => Certifying::Fails,
                    _ => Certifying::Unlisted,
                }
            }
            PrivateKey::MlDsa(_) | PrivateKey::SlhDsa(_) => {
                if self.mu {
                    Certifying::Fails
                } else if !self.context.is_empty() || self.raw || self.entropy.is_some() {
                    Certifying::Unlisted
                } else {
                    Certifying::Signs {
                        deterministic: self.deterministic,
                    }
                }
            }
            _ => Certifying::Fails,
        }
    }
}

impl RsaParams {
    /// PSS for a certificate: the salt length the oracle settles on for
    /// `key` (RFC 8017 section 9.1.1: at most emLen - hLen - 2 bytes).
    fn certifying_pss(&self, key: &RsaPrivateKey) -> Certifying {
        let Some(digest) = self.digest else {
            return Certifying::Fails;
        };
        let em_len = key.public_key().bits().saturating_sub(1).div_ceil(8);
        let h_len = digest.output_len();
        let Some(max) = em_len.checked_sub(h_len + 2) else {
            return Certifying::Fails;
        };
        let salt = match self.salt {
            Some(SaltLength::Exact(len)) => len,
            Some(SaltLength::Digest) => h_len,
            Some(SaltLength::Max | SaltLength::Auto) => max,
            Some(SaltLength::AutoDigestMax) => h_len.min(max),
            None => match self.restrictions {
                Some(restricted) => usize::try_from(restricted.salt_length()).unwrap_or(usize::MAX),
                None => h_len.min(max),
            },
        };
        if salt > max {
            return Certifying::Fails;
        }
        Certifying::Pss {
            digest,
            mgf1: self.mgf1.unwrap_or(digest),
            salt,
        }
    }
}

/// Whether the oracle signs with RSA over `digest`, or takes it for MGF1:
/// every digest PKCS#1 v1.5 has a DigestInfo for, so not an XOF, BLAKE2,
/// KECCAK, or SHA-256/192.
pub fn rsa_signs(digest: Algorithm) -> bool {
    digest_info_prefix(digest).is_some()
}

/// The longest salt `rsa_pss_saltlen` takes: the oracle keeps it in a C
/// `int`.
const MAX_SALT: usize = 0x7fff_ffff;

/// A salt length as `rsa_pss_saltlen` reads it: `digest`, `max`, `auto`,
/// `auto-digestmax`, or a decimal integer up to 2^31 - 1, which may start
/// with white space and a sign; -1 to -4 are the four names.
fn salt_length(value: &[u8]) -> Option<SaltLength> {
    let text = std::str::from_utf8(value).ok()?;
    if let Some(named) = ["digest", "auto", "max", "auto-digestmax"]
        .into_iter()
        .find(|name| *name == text)
    {
        return SaltLength::from_name(named);
    }
    let number = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, digits) = match number.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, number.strip_prefix('+').unwrap_or(number)),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let magnitude: usize = digits.parse().ok().filter(|&len| len <= MAX_SALT)?;
    match (negative, magnitude) {
        (false, len) | (true, len @ 0) => Some(SaltLength::Exact(len)),
        (true, 1) => Some(SaltLength::Digest),
        (true, 2) => Some(SaltLength::Auto),
        (true, 3) => Some(SaltLength::Max),
        (true, 4) => Some(SaltLength::AutoDigestMax),
        (true, _) => None,
    }
}

/// The smallest PKCS#1 v1.5 padding string: 8 bytes of `ff`.
const MIN_PADDING: usize = 8;

/// An RSA signature of `input` under `params`, or `None` when the input
/// does not fit: a digest of the wrong length, a raw input too long for
/// the key, PSS without a digest, or no padding and an input that is not
/// as long as the modulus.
fn rsa_sign(key: &RsaPrivateKey, params: &RsaParams, input: &[u8]) -> Option<Vec<u8>> {
    let mut rng = SystemRng;
    match params.padding {
        Padding::Pkcs1 => match params.digest {
            Some(digest) => key.sign_pkcs1v15(digest, input, &mut rng).ok(),
            None => key
                .sign_raw(&pkcs1_block(input, key.public_key().size())?, &mut rng)
                .ok(),
        },
        Padding::Pss => key.sign_pss(&params.pss()?, input, &mut rng).ok(),
        Padding::None if input.len() == key.public_key().size() => {
            key.sign_raw(input, &mut rng).ok()
        }
        Padding::None => None,
        Padding::X931 => key.sign_x931(params.digest?, input, &mut rng).ok(),
    }
}

/// Whether `signature` is an RSA signature of `input` under `params`.
fn rsa_verify(key: &RsaPublicKey, params: &RsaParams, input: &[u8], signature: &[u8]) -> bool {
    match params.padding {
        Padding::Pkcs1 => match params.digest {
            Some(digest) => key.verify_pkcs1v15(digest, input, signature).is_ok(),
            None => pkcs1_block(input, key.size())
                .zip(key.verify_raw(signature).ok())
                .is_some_and(|(expected, block)| expected == block),
        },
        Padding::Pss => params
            .pss()
            .is_some_and(|pss| key.verify_pss(&pss, input, signature).is_ok()),
        Padding::None => key.verify_raw(signature).is_ok_and(|block| block == input),
        Padding::X931 => params
            .digest
            .is_some_and(|digest| key.verify_x931(digest, input, signature).is_ok()),
    }
}

/// What `signature` recovers under `key` (`-verifyrecover`): the whole
/// block with no padding, a shorter signature read as the number it spells;
/// the PKCS#1 v1.5 payload, or with a digest set its DigestInfo's digest; or
/// the ANSI X9.31 digest. `None` when the signature does not check, as the
/// oracle's verification would refuse it.
fn rsa_recover(key: &RsaPublicKey, params: &RsaParams, signature: &[u8]) -> Option<Vec<u8>> {
    match params.padding {
        Padding::None => key.verify_raw(&padded(signature, key.size())?).ok(),
        Padding::Pkcs1 => {
            // With no digest the oracle reads the signature as an integer,
            // so one shorter than the modulus gets its leading zeros back;
            // with a digest it takes only a signature of the modulus's length.
            let block = match params.digest {
                None => key.verify_raw(&padded(signature, key.size())?).ok()?,
                Some(_) => key.verify_raw(signature).ok()?,
            };
            let payload = pkcs1_payload(&block)?;
            match params.digest {
                None => Some(payload.to_vec()),
                Some(digest) => payload
                    .strip_prefix(digest_info_prefix(digest)?)
                    .filter(|value| value.len() == digest.output_len())
                    .map(<[u8]>::to_vec),
            }
        }
        Padding::X931 => x931_recover(key, params.digest?, signature),
        Padding::Pss => None,
    }
}

/// The data of a PKCS#1 v1.5 signature block: `00 01`, at least 8 bytes
/// of `ff`, `00`, then the data.
fn pkcs1_payload(block: &[u8]) -> Option<&[u8]> {
    let rest = block.strip_prefix(&[0x00, 0x01])?;
    let padding = rest.iter().take_while(|&&byte| byte == 0xff).count();
    if padding < MIN_PADDING {
        return None;
    }
    rest.get(padding..)?.strip_prefix(&[0x00])
}

/// The digest an ANSI X9.31 signature holds: the block is `s^e mod n` when
/// its last four bits are 12 and `n` less that otherwise, and the digest
/// sits before its last two bytes. The whole signature is then checked
/// against that digest, which settles every other byte of the block.
fn x931_recover(key: &RsaPublicKey, digest: Algorithm, signature: &[u8]) -> Option<Vec<u8>> {
    let k = key.size();
    let recovered = key.verify_raw(&padded(signature, k)?).ok()?;
    let block = if recovered.last()? & 0x0f == 0x0c {
        recovered
    } else {
        sub_be(&key.n(), &recovered)?
    };
    let end = k.checked_sub(2)?;
    let candidate = block.get(end.checked_sub(digest.output_len())?..end)?;
    key.verify_x931(digest, candidate, signature).ok()?;
    Some(candidate.to_vec())
}

/// `signature` left-padded with zeros to `k` bytes, the number it spells;
/// `None` when it is longer.
fn padded(signature: &[u8], k: usize) -> Option<Vec<u8>> {
    let pad = k.checked_sub(signature.len())?;
    Some([&vec![0u8; pad][..], signature].concat())
}

/// `a - b` for big-endian numbers of the same length with `a >= b`.
fn sub_be(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    if a.len() != b.len() {
        return None;
    }
    let mut out = vec![0u8; a.len()];
    let mut borrow = 0u16;
    for ((slot, &x), &y) in out.iter_mut().zip(a).zip(b).rev() {
        let diff = 0x100 + u16::from(x) - u16::from(y) - borrow;
        *slot = (diff & 0xff) as u8;
        borrow = u16::from(diff < 0x100);
    }
    (borrow == 0).then_some(out)
}

/// What `signature` recovers under an RSA key (`-verifyrecover`): the
/// whole block with no padding, the PKCS#1 v1.5 data or its DigestInfo's
/// digest, or the ANSI X9.31 digest; `None` when the signature does not
/// check, and for every other key.
pub fn recover(key: &PublicKey, params: &SignatureParams, signature: &[u8]) -> Option<Vec<u8>> {
    match key {
        PublicKey::Rsa(key) => rsa_recover(key, &params.rsa, signature),
        _ => None,
    }
}

/// The PKCS#1 v1.5 signature block of raw data, with no DigestInfo, as the
/// oracle signs an input when no digest is set: `00 01 ff .. ff 00` and the
/// data, `len` bytes in all. `None` when the data leaves less than 8 bytes
/// of padding.
fn pkcs1_block(data: &[u8], len: usize) -> Option<Vec<u8>> {
    let padding = len
        .checked_sub(data.len() + 3)
        .filter(|&padding| padding >= MIN_PADDING)?;
    let mut block = Vec::with_capacity(len);
    block.extend_from_slice(&[0x00, 0x01]);
    block.resize(2 + padding, 0xff);
    block.push(0x00);
    block.extend_from_slice(data);
    Some(block)
}

/// The signature of `message`, or `None` when the key does not sign this
/// way, the parameters do not fit the message (a μ that is not 64 bytes),
/// the system's generator fails, or ML-DSA signing reaches the attempt
/// limit of FIPS 204 Appendix C.
pub fn sign(key: &PrivateKey, params: &SignatureParams, message: &[u8]) -> Option<Vec<u8>> {
    match key {
        PrivateKey::MlDsa(key) => {
            let rnd = match &params.entropy {
                Some(entropy) => {
                    Zeroizing::new(<[u8; ML_DSA_RND_LEN]>::try_from(&entropy[..]).ok()?)
                }
                None if params.deterministic => Zeroizing::new([0; ML_DSA_RND_LEN]),
                None => {
                    let mut rnd = Zeroizing::new([0; ML_DSA_RND_LEN]);
                    SystemRng.fill_bytes(&mut rnd[..]).ok()?;
                    rnd
                }
            };
            if params.mu {
                return key.sign_mu(message.try_into().ok()?, &rnd).ok();
            }
            key.sign_internal(&params.encode(message), &rnd).ok()
        }
        PrivateKey::SlhDsa(key) => {
            let random;
            let addrnd = match &params.entropy {
                Some(entropy) => Some(&entropy[..]),
                None if params.deterministic => None,
                None => {
                    let mut bytes = Zeroizing::new(vec![0; key.parameter_set().n()]);
                    SystemRng.fill_bytes(&mut bytes).ok()?;
                    random = bytes;
                    Some(&random[..])
                }
            };
            key.sign_internal(&params.encode(message), addrnd).ok()
        }
        PrivateKey::Ed25519(key) => match params.instance {
            EdInstance::Pure if params.context.is_empty() => Some(key.sign(message)),
            EdInstance::Pure => None,
            EdInstance::Context => key.sign_ctx(message, &params.context).ok(),
            EdInstance::Prehash => key.sign_prehash(message, &params.context).ok(),
        }
        .map(Vec::from),
        PrivateKey::Ed448(key) => match params.instance {
            EdInstance::Prehash => key.sign_prehash(message, &params.context),
            _ => key.sign_ctx(message, &params.context),
        }
        .ok()
        .map(Vec::from),
        PrivateKey::Ec { key, .. } => {
            let ec = &params.ec;
            if !ec.fits(message) {
                return None;
            }
            let signature = if ec.deterministic {
                key.sign_digest_deterministic(message, ec.digest?)
            } else {
                key.sign_digest(message, &mut SystemRng)
            };
            signature.ok().map(|signature| signature.to_der())
        }
        PrivateKey::Rsa(key) | PrivateKey::RsaPss { key, .. } => {
            rsa_sign(key, &params.rsa, message)
        }
        _ => None,
    }
}

/// Whether `signature` is a valid signature of `message` under `key`.
pub fn verify(key: &PublicKey, params: &SignatureParams, message: &[u8], signature: &[u8]) -> bool {
    match key {
        PublicKey::MlDsa(key) => {
            if params.mu {
                return <&[u8; 64]>::try_from(message)
                    .is_ok_and(|mu| key.verify_mu(mu, signature).is_ok());
            }
            key.verify_internal(&params.encode(message), signature)
                .is_ok()
        }
        PublicKey::SlhDsa(key) => key
            .verify_internal(&params.encode(message), signature)
            .is_ok(),
        PublicKey::Ed25519(key) => <&[u8; 64]>::try_from(signature).is_ok_and(|signature| {
            let context = &params.context;
            match params.instance {
                EdInstance::Pure => context.is_empty() && key.verify(message, signature).is_ok(),
                EdInstance::Context => key.verify_ctx(message, context, signature).is_ok(),
                EdInstance::Prehash => key.verify_prehash(message, context, signature).is_ok(),
            }
        }),
        PublicKey::Ed448(key) => <&[u8; 114]>::try_from(signature).is_ok_and(|signature| {
            match params.instance {
                EdInstance::Prehash => key.verify_prehash(message, &params.context, signature),
                _ => key.verify_ctx(message, &params.context, signature),
            }
            .is_ok()
        }),
        PublicKey::Ec { key, .. } => {
            params.ec.fits(message)
                && ec::Signature::from_der(key.curve(), signature)
                    .is_ok_and(|signature| key.verify_digest(message, &signature).is_ok())
        }
        PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. } => {
            rsa_verify(key, &params.rsa, message, signature)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
    use oxi_ssl::pkey::{ec, ml_dsa, slh_dsa};

    use oxi_ssl::hash::{Algorithm, Hasher};
    use oxi_ssl::pkey::rsa::RsaPublicKey;

    use super::{Padding, RsaParams, SignatureParams, rsa_verify, sign, verify};
    use crate::keys::hex_bytes;

    /// CAVP's X9.31 moduli (186-2rsatestvectors.zip, SigGenRSA_186-2.rsp,
    /// sha256 65ea8af4bf3d4ecd09222cf24458b997d6b393d4cd49be32114116f32f42c0df),
    /// each with e = 65537.
    const N_1024: &str = concat!(
        "909d1c40da8b0840be7d0e626539c5884f907b505d7e573deeee1d66c5b73e6a",
        "38f376aaf4cdd97441034e9a7f055d5b53f93567393364cdc591b8f86668cae2",
        "a5fb1432eac3883381e7cd299c7dbaaba74a22a02263678be43ccc01cb936b20",
        "f7c968284524691f1ffa28ad8f00a8a929da99bc4b3bd757743912e5de708851",
    );
    const N_2048: &str = concat!(
        "be7a684b40e23a5b4dc2f0f8ac756594fd8ba8114bd1664bd83ab363bda2f758",
        "b73876bd8ee4650461b596248f9149d39a646bb1064e6f773f7b63611bd711f2",
        "0e64c745f7c7ad2e753e48b68ff62c52d616a805489492b718931eda9094e76d",
        "75beddbc74e7c669cddceceed553dfbbc9cbf49bc8962647fe38070a8503e08e",
        "681fb7495dff63d32020c1047bec3ef6833ffd39ff3054bf7a3578fb32aebce3",
        "3f5fc3a18458a0ec71c66876e03a78ba09d7ee45e84394b5b0b732af8ae4a672",
        "b2f2d3444c99f836a16d31f7a5c96a9ae4fe12e6e2b8c3f16862d076a81edfe6",
        "c63eefbbd2978ae44659b353188206e487efcccd165d9902f3b20b72d9ad6011",
    );

    /// From the same file: the modulus, the digest, the message, and its
    /// signature, the first of each digest at 1,024 bits and the first SHA-256
    /// one at 2,048.
    const X931_VECTORS: [(&str, Algorithm, &str, &str); 5] = [
        (
            N_1024,
            Algorithm::Sha1,
            concat!(
                "12a5a431de0a636ff29f684fc22054828cdffd11815db5962517d0abf8a260a3",
                "56fa43789c1860058cc22d75f3a775fc88ab58c51880932be076012b3b946219",
                "7de75c931e1abfb41b470d89990d3ac9cbe3b0c017ab968d748b528d17f84c17",
                "4e13f56aac3909e366d51174fd792b511d2e0decc6084824a9fdcab9d5f6a704",
            ),
            concat!(
                "2dd5aeefb9d62496c4865a9e01ea8d7348acd93eeef630e1af28e25fccd84f72",
                "f8cbf2c1a5a767c55810c0c8a492aeac905f65f35ea8f30fe5dcdc076e3a4319",
                "d86f29b1d3361488ae6375d348200a46cf678915f2951e7c5d920398fabf2e98",
                "4d79f65397dbd197540d220b06bb0ddcdbc3939a86f359ec04f1c96c67c9c847",
            ),
        ),
        (
            N_1024,
            Algorithm::Sha256,
            concat!(
                "84cb540c9bb73a9973f183182b6d66b1d939c3957ba7b73f31ae6dfaa98e37a3",
                "dab3ddb0f5dc3571987cf3964560c3f21493957ea47f38a157542baebfaeb0af",
                "5372216167f8877f5b706943127ee22ba528f6f959f226fdcf4742967b1b7ff7",
                "57cfca27d9555b4b22948c28780eece4f6c08f0c8249a9dc004f5bbac51fcd03",
            ),
            concat!(
                "15370e2bfb288230846f0bc4e9738cc44ea84990ec46fe1484455be520ccc361",
                "82bb99dd79de597084500753843124534ef8969ac2b9e3df47d01968d623590c",
                "376e43302bbea2371d2d6408214b7b5840b4e8590de5525aa260001490ef2da4",
                "0717bbbecc122697306f7a7bf8614774ffba80533c95bf60071cac3419b1e646",
            ),
        ),
        (
            N_1024,
            Algorithm::Sha384,
            concat!(
                "84cb540c9bb73a9973f183182b6d66b1d939c3957ba7b73f31ae6dfaa98e37a3",
                "dab3ddb0f5dc3571987cf3964560c3f21493957ea47f38a157542baebfaeb0af",
                "5372216167f8877f5b706943127ee22ba528f6f959f226fdcf4742967b1b7ff7",
                "57cfca27d9555b4b22948c28780eece4f6c08f0c8249a9dc004f5bbac51fcd03",
            ),
            concat!(
                "39e4319e73b36606a1cfb516631b08d9fe13745fe946f7adb84fd84e69065267",
                "d0511995bbd221eec9dc5732794bc389d0e46d5a623e97be3ea829a4abf022dc",
                "a5bc677bca7c4c616cef0f1ffc09b9ce3d721a75941e4ed3649692de706b9b83",
                "e94665373a2a77b57a1a264070d217c6cd185f9107bc66c22f7a111617e3ed00",
            ),
        ),
        (
            N_1024,
            Algorithm::Sha512,
            concat!(
                "84cb540c9bb73a9973f183182b6d66b1d939c3957ba7b73f31ae6dfaa98e37a3",
                "dab3ddb0f5dc3571987cf3964560c3f21493957ea47f38a157542baebfaeb0af",
                "5372216167f8877f5b706943127ee22ba528f6f959f226fdcf4742967b1b7ff7",
                "57cfca27d9555b4b22948c28780eece4f6c08f0c8249a9dc004f5bbac51fcd03",
            ),
            concat!(
                "3783e9dbc8986269e41cca4c93569c86a9c74b5dcdf9b16d5059a86fb7fac4dd",
                "0270ae27110f8863ce7966c67b3bdd15cda7a93cc81c4673c6c58172f5daddd3",
                "c321c37534624e5e3a8fb9a2eabaad6d317f3f4b80eec77dea1d2981f803558c",
                "fb9afcda0641bae9b349cce36e4d70319a63efbd2d95b031710f9bdc54ce6153",
            ),
        ),
        (
            N_2048,
            Algorithm::Sha256,
            concat!(
                "e7cddf8b543f9970aa6fb746d61f48ef01694d7cccf51bfada6f008e903829c5",
                "185cc325acc5610811ae9eaa615a03800e052bcb241b246ecea819fc1c0f2e16",
                "0300acf4a6a45e41d31a3b2cd12744bc5929b063e24d47d722020c1dd1ae1ee6",
                "b09fe01fca4458c4f99dd5f5adf0d54be9be256c8ef54adddc672018367bc1df",
            ),
            concat!(
                "282e12e3932659656bdccc899eb261c4f7254ee17ded5d60e2d47f018d37765e",
                "c153f2a56603f612971cec91ff8f64bda9100d52a5bda673a4aa0cf5cdae8429",
                "370f3ccf9fa691ee06e0f19477c5e0bc64530a5ac55182051774f7fa1b6a8119",
                "f98a512b8aa396a604c4069b137b14bf24f652952cdf42c236830769f6e66696",
                "911cd6de4f14d1cca1757661a44e95d975537616706294a714c5de0c1f0e0488",
                "702e4ecd7a63084c03e11bffa366661206b352fa2162dfc15288a401b5db6610",
                "cd6ef2c4619ad0a2dd5cd7f57878e583b4e80093e6248b9d6c1e2eb8c6fdcf87",
                "5f97c8688cdbef45ab2d610952591c034c60570907a16035ec79e365384954dd",
            ),
        ),
    ];

    const ML_DSA_44: KeyAlgorithm = KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44);
    const SLH_128F: KeyAlgorithm = KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_128f);

    #[test]
    fn each_family_takes_its_own_parameters() {
        let mut params = SignatureParams::default();
        assert_eq!(params.set(ML_DSA_44, b"mu", b"1"), Some(()));
        assert_eq!(params.set(SLH_128F, b"mu", b"1"), None);
        assert_eq!(params.set(ML_DSA_44, b"hextest-entropy", b"00"), None);
        assert_eq!(
            params.set(SLH_128F, b"test-entropy", b"0123456789abcdef"),
            Some(())
        );
        assert_eq!(params.set(ML_DSA_44, b"context-string", &[b'a'; 256]), None);
        assert_eq!(
            params.set(ML_DSA_44, b"context-string", &[b'a'; 255]),
            Some(())
        );
    }

    #[test]
    fn ml_dsa_is_deterministic_for_one_alone() {
        let mut params = SignatureParams::default();
        let _ = params.set(ML_DSA_44, b"deterministic", b"2");
        assert!(!params.deterministic);
        let _ = params.set(SLH_128F, b"deterministic", b"2");
        assert!(params.deterministic);
    }

    #[test]
    fn a_context_must_match_to_verify() {
        let key = PrivateKey::from(ml_dsa::SigningKey::from_seed(
            ml_dsa::ParameterSet::MlDsa44,
            &[7; 32],
        ));
        let mut signing = SignatureParams::default();
        let _ = signing.set(ML_DSA_44, b"context-string", b"abc");
        let signature = sign(&key, &signing, b"message").unwrap_or_default();
        let public = key.public_key();
        assert!(verify(&public, &signing, b"message", &signature));
        assert!(!verify(
            &public,
            &SignatureParams::default(),
            b"message",
            &signature
        ));
    }

    /// The settings each list of parameters leaves an RSA key with, by
    /// whether each was taken.
    fn rsa_takes(opts: &[(&str, &str)]) -> Vec<bool> {
        let mut params = SignatureParams::default();
        opts.iter()
            .map(|(name, value)| {
                params
                    .set(KeyAlgorithm::Rsa, name.as_bytes(), value.as_bytes())
                    .is_some()
            })
            .collect()
    }

    /// 4.1.1 refuses no padding once a digest is set, PSS's SHA-1 included,
    /// and a digest once no padding is; X9.31 takes PSS's SHA-1.
    #[test]
    fn no_padding_takes_no_digest() {
        let none = ("rsa_padding_mode", "none");
        let pss = ("rsa_padding_mode", "pss");
        let pkcs1 = ("rsa_padding_mode", "pkcs1");
        let sha256 = ("digest", "sha256");
        assert_eq!(rsa_takes(&[sha256, none]), [true, false]);
        assert_eq!(rsa_takes(&[pss, pkcs1, none]), [true, true, false]);
        assert_eq!(
            rsa_takes(&[none, sha256, pkcs1, sha256]),
            [true, false, true, true]
        );
        assert_eq!(rsa_takes(&[none, none, pkcs1]), [true, true, true]);
        assert_eq!(
            rsa_takes(&[pss, ("rsa_padding_mode", "x931")]),
            [true, true]
        );
        let mut params = SignatureParams::default();
        params.rsa.rsa_key = true;
        assert_eq!(params.prehashed(Algorithm::Sha256), Some(()));
        assert_eq!(
            params.set(KeyAlgorithm::Rsa, b"rsa_padding_mode", b"none"),
            None
        );
    }

    /// ECDSA takes any digest but an XOF, the command's own again when it
    /// hashed the input, and signs with RFC 6979's nonce for `nonce-type:1`
    /// alone, which needs the digest.
    #[test]
    fn ecdsa_takes_a_digest_and_a_nonce_type() {
        let ec = KeyAlgorithm::Ec;
        let mut params = SignatureParams::default();
        assert_eq!(params.set(ec, b"digest", b"shake128"), None);
        assert_eq!(params.set(ec, b"nonce-type", b"-1"), None);
        assert_eq!(params.set(ec, b"bogus", b"1"), None);
        assert_eq!(params.prehashed(Algorithm::Sha256), Some(()));
        assert_eq!(params.set(ec, b"digest", b"sha1"), None);
        assert_eq!(params.set(ec, b"digest", b"SHA2-256"), Some(()));
        assert_eq!(params.prehashed(Algorithm::Shake128), None);

        let key = ec::PrivateKey::from_bytes(ec::Curve::P256, &[7; 32])
            .map(PrivateKey::from)
            .unwrap_or_else(|err| panic!("{err}"));
        let digest = [0x5a; 32];
        let mut deterministic = SignatureParams::default();
        assert_eq!(deterministic.set(ec, b"nonce-type", b"1"), Some(()));
        assert_eq!(sign(&key, &deterministic, &digest), None);
        assert_eq!(deterministic.set(ec, b"digest", b"sha256"), Some(()));
        let first = sign(&key, &deterministic, &digest);
        assert!(first.is_some());
        assert_eq!(sign(&key, &deterministic, &digest), first);
        assert_eq!(sign(&key, &deterministic, &digest[1..]), None);
        let mut random = SignatureParams::default();
        assert_eq!(random.set(ec, b"nonce-type", b"2"), Some(()));
        let signature = sign(&key, &random, &digest).unwrap_or_default();
        assert_ne!(Some(&signature), first.as_ref());
        assert!(verify(
            &key.public_key(),
            &deterministic,
            &digest,
            &signature
        ));
        assert!(!verify(
            &key.public_key(),
            &deterministic,
            &digest[1..],
            &signature
        ));
    }

    /// CAVP's X9.31 signatures verify, and fail over another message.
    #[test]
    fn x931_signatures_verify_by_cavp() {
        let hex = |text: &str| hex_bytes(text.as_bytes()).map(|bytes| bytes.to_vec());
        for (n, digest, message, signature) in X931_VECTORS {
            let (Some(n), Some(message), Some(signature)) = (hex(n), hex(message), hex(signature))
            else {
                panic!("a vector is not hex");
            };
            let key = RsaPublicKey::new(&n, &[1, 0, 1]).unwrap_or_else(|err| panic!("{err}"));
            let params = RsaParams {
                padding: Padding::X931,
                digest: Some(digest),
                ..RsaParams::default()
            };
            let mut hasher = Hasher::new(digest);
            hasher.update(&message);
            let mut hash = vec![0; digest.output_len()];
            hasher
                .finalize_into(&mut hash)
                .unwrap_or_else(|err| panic!("{err}"));
            assert!(rsa_verify(&key, &params, &hash, &signature), "{digest:?}");
            hash[0] ^= 1;
            assert!(!rsa_verify(&key, &params, &hash, &signature), "{digest:?}");
        }
    }

    /// 4.1.1's X9.31 signature over SHA-256 of `m11` by a 768-bit key,
    /// which starts with a zero byte: both oracles verify it with that byte
    /// dropped, as a number, and so does oxi-ssl.
    #[test]
    fn an_x931_signature_one_byte_short_verifies() {
        let hex = |text: &str| hex_bytes(text.as_bytes()).map(|bytes| bytes.to_vec());
        let (Some(n), Some(hash), Some(signature)) = (
            hex(concat!(
                "c61c86b6e25b8e6d4ca52c698aa61ad402d72b62ea2b7b705a57a9f196e724db",
                "ccbfbb5b2302f7a145bc6f410cfcd5a3356609d7dabfca7cfb6808f5412b5a16",
                "2430470123e2ccd78d05f3e7f5b8dfe9b48d008b0f018172ab05275e9ffc0431",
            )),
            hex("bb85e451e092b31aedb250d1883a6dd8f7f8de1e302fa7167ab7f9044b0f8040"),
            hex(concat!(
                "00807a965d25769a91e40878f2304edb2133c6e3f89d649e96502842950854fd",
                "3d22365ddd270e4cfd3a84d6b021322e520b6a589c0597c53a4f271aae84c8bd",
                "e5b597d4abbdb74944d78151f4327dbdaf024d82ff254ec0215d7d731b724a10",
            )),
        ) else {
            panic!("a vector is not hex");
        };
        let key = RsaPublicKey::new(&n, &[1, 0, 1]).unwrap_or_else(|err| panic!("{err}"));
        let params = RsaParams {
            padding: Padding::X931,
            digest: Some(Algorithm::Sha256),
            ..RsaParams::default()
        };
        assert!(rsa_verify(&key, &params, &hash, &signature));
        assert!(rsa_verify(&key, &params, &hash, &signature[1..]));
        assert!(!rsa_verify(&key, &params, &hash, &signature[2..]));
    }

    /// 4.1.1's X9.31 signatures over SHA-512, by a 536-bit key, whose
    /// block's header is `6a`, and a 544-bit one, whose header is `6b ba`:
    /// the oracle verifies the first and refuses the second, its own.
    #[test]
    fn x931_short_headers_verify_as_the_oracles_do() {
        let hex = |text: &str| hex_bytes(text.as_bytes()).map(|bytes| bytes.to_vec());
        let hash = hex(concat!(
            "07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb64",
            "2e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6",
        ));
        let cases = [
            (
                concat!(
                    "c3aecd31c56fd00614a3eda52096802c49dcf0f62f165a5269db2b3f616e61f6",
                    "47adb1ade8fa8332045492adacea874f1b155dd67b0580b723c94f69bfa39cc7",
                    "0b3a33",
                ),
                concat!(
                    "305aaaff0cf99485ce06999fcb0fa1732908ca87cd65f95ffb0cfb62d530d0c1",
                    "a009f1e5bed64841f815e78fa4573caa1866ad4bd6a93b1334b04280718ec652",
                    "e5b572",
                ),
                true,
            ),
            (
                concat!(
                    "a2f5019fde29e5e9b64f52f27ff5753c38c2995fa5e2687d5a96a00e328ba33f",
                    "e7206957ee0220e596c32adcb04c03d2b8eae3a1b842858c1f3b09299ba398ee",
                    "5a19424d",
                ),
                concat!(
                    "318ea53256aa946414969adc7b30f8f17136b160e8b58a3e30e9b97231598a45",
                    "76c24ceee7c1bfe4155af3edcc20b51bf5e4584365e413f8d36679f5ae449d8f",
                    "66f34b91",
                ),
                false,
            ),
        ];
        let params = RsaParams {
            padding: Padding::X931,
            digest: Some(Algorithm::Sha512),
            ..RsaParams::default()
        };
        for (n, signature, verifies) in cases {
            let (Some(n), Some(signature), Some(hash)) = (hex(n), hex(signature), hash.as_ref())
            else {
                panic!("a vector is not hex");
            };
            let key = RsaPublicKey::new(&n, &[1, 0, 1]).unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(
                rsa_verify(&key, &params, hash, &signature),
                verifies,
                "{}",
                n.len()
            );
        }
    }
}
