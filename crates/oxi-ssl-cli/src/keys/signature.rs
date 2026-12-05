//! Signing and verifying with the keys the commands take, under the
//! parameters `pkeyutl -pkeyopt` and `dgst -sigopt` set
//! (EVP_SIGNATURE-ML-DSA(7), EVP_SIGNATURE-SLH-DSA(7)).
//!
//! ML-DSA and SLH-DSA sign M′ = `0 ‖ len(ctx) ‖ ctx ‖ M` by default, or M
//! itself with `message-encoding` off; ML-DSA can also sign a μ the caller
//! computed. Ed25519 and Ed448 sign the message as pure EdDSA, or as the
//! `instance` the caller names, with a context string where the instance
//! takes one (RFC 8032). ECDSA signs its input as a digest the caller
//! computed, and the signature is DER.

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl::pkey::ec;
use oxi_ssl::rand::{Rng, SystemRng};
use zeroize::Zeroizing;

use super::{int_value, switch, text_or_hex};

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
    /// Sets the parameter `name` to `value` for a key of `algorithm`, by
    /// the oracle's rules. `None` for a name or value it does not take,
    /// which the oracle refuses when the parameter is set.
    pub fn set(&mut self, algorithm: KeyAlgorithm, name: &[u8], value: &[u8]) -> Option<()> {
        let (entropy_len, ml_dsa) = match algorithm {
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
        PrivateKey::Ec { key, .. } => key
            .sign_digest(message, &mut SystemRng)
            .ok()
            .map(|signature| signature.to_der()),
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
        PublicKey::Ec { key, .. } => ec::Signature::from_der(key.curve(), signature)
            .is_ok_and(|signature| key.verify_digest(message, &signature).is_ok()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
    use oxi_ssl::pkey::{ml_dsa, slh_dsa};

    use super::{SignatureParams, sign, verify};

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
}
