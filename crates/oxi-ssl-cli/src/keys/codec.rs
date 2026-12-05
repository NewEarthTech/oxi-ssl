//! How ML-KEM and ML-DSA private keys are read and written: the provider
//! parameters `-provparam` sets and the encoder parameters `-encopt` sets
//! (EVP_PKEY-ML-KEM(7), EVP_PKEY-ML-DSA(7)).
//!
//! The oracle keeps one set of parameters per algorithm family, named
//! `ml-kem.<name>` and `ml-dsa.<name>`: `input_formats`, `prefer_seed`,
//! `output_formats`, and `retain_seed`. `-encopt output_formats:<list>`
//! sets the forms of whatever key is written, and overrides
//! `retain_seed=no`. Every other provider parameter is ignored, as the
//! oracle ignores the ones its provider does not know.

use oxi_ssl::pkcs::{DecodeOptions, EncodeOptions, KeyAlgorithm, MlKeyFormat};

/// The parameters of one family.
#[derive(Clone, Debug, Default)]
struct Family {
    encode: EncodeOptions,
    decode: DecodeOptions,
}

impl Family {
    /// Sets the parameter `name` of this family to `value`, ignoring a
    /// name the family does not have.
    fn set(&mut self, name: &str, value: &str) {
        match name {
            "output_formats" => self.encode.output_formats = MlKeyFormat::parse_list(value),
            "input_formats" => self.decode.input_formats = MlKeyFormat::parse_list(value),
            "retain_seed" => self.encode.retain_seed = truth(value),
            "prefer_seed" => self.decode.prefer_seed = truth(value),
            _ => {}
        }
    }
}

/// A boolean provider parameter: false for `no`, `false`, `off`, and `0`
/// in any letter case, true for anything else.
fn truth(value: &str) -> bool {
    !["no", "false", "off", "0"]
        .iter()
        .any(|word| word.eq_ignore_ascii_case(value))
}

/// Why `-encopt` stops the key from being written, found when it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncoptError {
    /// A value with no `:`, which the oracle reports on its own line.
    MissingValue(String),
    /// A parameter name the encoder does not have.
    UnknownName,
}

/// The ML-KEM and ML-DSA key-file settings of one command line.
#[derive(Clone, Debug, Default)]
pub struct KeyCodecs {
    ml_kem: Family,
    ml_dsa: Family,
    /// The forms `-encopt output_formats:` named, which apply to both
    /// families and win over `retain_seed`.
    encopt_formats: Option<Vec<MlKeyFormat>>,
    encopt_error: Option<EncoptError>,
}

impl KeyCodecs {
    /// Applies one `-provparam` value, `[provider:]name=value`.
    ///
    /// # Errors
    ///
    /// The line the oracle prints after the command name: for a value with
    /// no `=` or no name, or a provider other than `default`.
    pub fn provparam(&mut self, text: &str) -> Result<(), String> {
        let malformed = || format!("malformed '-provparam' option value: '{text}'");
        let (key, value) = text.split_once('=').ok_or_else(malformed)?;
        let (provider, name) = key.split_once(':').unwrap_or(("", key));
        let name = name.trim();
        if name.is_empty() {
            return Err(malformed());
        }
        if !provider.is_empty() && provider != "default" {
            return Err(format!("No provider named '{provider}' is loaded"));
        }
        let value = value.trim();
        if let Some(name) = name.strip_prefix("ml-kem.") {
            self.ml_kem.set(name, value);
        } else if let Some(name) = name.strip_prefix("ml-dsa.") {
            self.ml_dsa.set(name, value);
        }
        Ok(())
    }

    /// Applies one `-encopt` value, `name:value`. An error is kept and
    /// reported when the key is written, as the oracle reports it.
    pub fn encopt(&mut self, text: &str) {
        let Some((name, value)) = text.split_once(':') else {
            self.encopt_error = Some(EncoptError::MissingValue(text.to_string()));
            return;
        };
        if name != "output_formats" {
            self.encopt_error = Some(EncoptError::UnknownName);
        } else if !value.is_empty() {
            self.encopt_formats = Some(MlKeyFormat::parse_list(value));
        }
    }

    /// Why the private key cannot be written, if `-encopt` said so.
    pub fn encopt_error(&self) -> Option<&EncoptError> {
        self.encopt_error.as_ref()
    }

    /// How a key of `algorithm` is read.
    pub fn decode_options(&self, algorithm: KeyAlgorithm) -> DecodeOptions {
        match algorithm {
            KeyAlgorithm::MlKem(_) => self.ml_kem.decode.clone(),
            KeyAlgorithm::MlDsa(_) => self.ml_dsa.decode.clone(),
            _ => DecodeOptions::default(),
        }
    }

    /// How a key of `algorithm` is written.
    pub fn encode_options(&self, algorithm: KeyAlgorithm) -> EncodeOptions {
        let mut options = match algorithm {
            KeyAlgorithm::MlKem(_) => self.ml_kem.encode.clone(),
            KeyAlgorithm::MlDsa(_) => self.ml_dsa.encode.clone(),
            _ => EncodeOptions::default(),
        };
        if let Some(formats) = &self.encopt_formats {
            options.output_formats.clone_from(formats);
            options.retain_seed = true;
        }
        options
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::{KeyAlgorithm, MlKeyFormat};
    use oxi_ssl::pkey::{ml_dsa, ml_kem};

    use super::{EncoptError, KeyCodecs, truth};

    const ML_DSA: KeyAlgorithm = KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44);
    const ML_KEM: KeyAlgorithm = KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512);

    #[test]
    fn only_four_words_are_false() {
        let falses: Vec<&str> = ["no", "NO", "False", "off", "0", "00", "n", "", "yes", "2"]
            .into_iter()
            .filter(|word| !truth(word))
            .collect();
        assert_eq!(falses, ["no", "NO", "False", "off", "0"]);
    }

    #[test]
    fn each_family_has_its_own_parameters() {
        let mut codecs = KeyCodecs::default();
        assert_eq!(codecs.provparam("ml-dsa.retain_seed=no"), Ok(()));
        assert_eq!(
            codecs.provparam("default:ml-kem.output_formats=seed-only"),
            Ok(())
        );
        assert!(!codecs.encode_options(ML_DSA).retain_seed);
        assert!(codecs.encode_options(ML_KEM).retain_seed);
        assert_eq!(
            codecs.encode_options(ML_KEM).output_formats,
            [MlKeyFormat::SeedOnly]
        );
    }

    #[test]
    fn provparam_errors_follow_the_oracle() {
        let mut codecs = KeyCodecs::default();
        assert_eq!(
            codecs.provparam("bogus"),
            Err("malformed '-provparam' option value: 'bogus'".to_string())
        );
        assert_eq!(
            codecs.provparam("=x"),
            Err("malformed '-provparam' option value: '=x'".to_string())
        );
        assert_eq!(
            codecs.provparam("x:a=b"),
            Err("No provider named 'x' is loaded".to_string())
        );
        assert_eq!(codecs.provparam("bogus=1"), Ok(()));
        assert_eq!(codecs.provparam(":ml-dsa.retain_seed=no"), Ok(()));
        assert!(!codecs.encode_options(ML_DSA).retain_seed);
    }

    #[test]
    fn encopt_overrides_retain_seed_and_keeps_its_errors() {
        let mut codecs = KeyCodecs::default();
        assert_eq!(codecs.provparam("ml-dsa.retain_seed=no"), Ok(()));
        codecs.encopt("output_formats:seed-only");
        let options = codecs.encode_options(ML_DSA);
        assert_eq!(
            (
                options.output_formats.as_slice(),
                options.retain_seed,
                codecs.encopt_error()
            ),
            (&[MlKeyFormat::SeedOnly][..], true, None)
        );
        codecs.encopt("output_formats=seed-only");
        assert_eq!(
            codecs.encopt_error(),
            Some(&EncoptError::MissingValue(
                "output_formats=seed-only".to_string()
            ))
        );
    }
}
