//! Signing and verifying a whole message with ML-DSA or SLH-DSA, under the
//! parameters `pkeyutl -pkeyopt` and `dgst -sigopt` set
//! (EVP_SIGNATURE-ML-DSA(7), EVP_SIGNATURE-SLH-DSA(7)).
//!
//! Both sign M′ = `0 ‖ len(ctx) ‖ ctx ‖ M` by default, or M itself with
//! `message-encoding` off; ML-DSA can also sign a μ the caller computed.

use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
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
}

impl SignatureParams {
    /// Sets the parameter `name` to `value` for a key of `algorithm`, by
    /// the oracle's rules. `None` for a name or value it does not take,
    /// which the oracle refuses when the parameter is set.
    pub fn set(&mut self, algorithm: KeyAlgorithm, name: &str, value: &str) -> Option<()> {
        let (entropy_len, ml_dsa) = match algorithm {
            KeyAlgorithm::MlDsa(_) => (ML_DSA_RND_LEN, true),
            KeyAlgorithm::SlhDsa(set) => (set.n(), false),
            _ => return None,
        };
        match name {
            "deterministic" => {
                let value = int_value(value)?;
                // ML-DSA turns deterministic signing on for 1 alone.
                self.deterministic = if ml_dsa { value == 1 } else { switch(value) };
            }
            "test-entropy" | "hextest-entropy" => {
                let entropy = text_or_hex(name == "hextest-entropy", value)?;
                if entropy.len() != entropy_len {
                    return None;
                }
                self.entropy = Some(entropy);
            }
            "context-string" | "hexcontext-string" => {
                let context = text_or_hex(name == "hexcontext-string", value)?;
                if context.len() > MAX_CONTEXT {
                    return None;
                }
                self.context = context.to_vec();
            }
            "message-encoding" => self.raw = !switch(int_value(value)?),
            "mu" if ml_dsa => self.mu = switch(int_value(value)?),
            _ => return None,
        }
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
/// or the system's generator fails.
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
                return Some(key.sign_mu(message.try_into().ok()?, &rnd));
            }
            Some(key.sign_internal(&params.encode(message), &rnd))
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
        assert_eq!(params.set(ML_DSA_44, "mu", "1"), Some(()));
        assert_eq!(params.set(SLH_128F, "mu", "1"), None);
        assert_eq!(params.set(ML_DSA_44, "hextest-entropy", "00"), None);
        assert_eq!(
            params.set(SLH_128F, "test-entropy", "0123456789abcdef"),
            Some(())
        );
        assert_eq!(
            params.set(ML_DSA_44, "context-string", &"a".repeat(256)),
            None
        );
        assert_eq!(
            params.set(ML_DSA_44, "context-string", &"a".repeat(255)),
            Some(())
        );
    }

    #[test]
    fn ml_dsa_is_deterministic_for_one_alone() {
        let mut params = SignatureParams::default();
        let _ = params.set(ML_DSA_44, "deterministic", "2");
        assert!(!params.deterministic);
        let _ = params.set(SLH_128F, "deterministic", "2");
        assert!(params.deterministic);
    }

    #[test]
    fn a_context_must_match_to_verify() {
        let key = PrivateKey::from(ml_dsa::SigningKey::from_seed(
            ml_dsa::ParameterSet::MlDsa44,
            &[7; 32],
        ));
        let mut signing = SignatureParams::default();
        let _ = signing.set(ML_DSA_44, "context-string", "abc");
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
