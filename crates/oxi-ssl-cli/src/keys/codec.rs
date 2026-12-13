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

/// The most PBKDF2 iterations OpenSSL reads in an encrypted key.
const MAX_ITERATIONS: u32 = (1 << 31) - 1;

/// The parameters of one family.
#[derive(Clone, Debug, Default)]
struct Family {
    encode: EncodeOptions,
    decode: DecodeOptions,
}

impl Family {
    /// Sets the parameter `name` of this family to `value`, ignoring a
    /// name the family does not have.
    fn set(&mut self, name: &[u8], value: &[u8]) {
        match name {
            b"output_formats" => self.encode.output_formats = format_list(value),
            b"input_formats" => self.decode.input_formats = format_list(value),
            b"retain_seed" => self.encode.retain_seed = truth(value),
            b"prefer_seed" => self.decode.prefer_seed = truth(value),
            _ => {}
        }
    }
}

/// A list of key forms. A name that is not UTF-8 names no form, which the
/// list skips.
fn format_list(value: &[u8]) -> Vec<MlKeyFormat> {
    MlKeyFormat::parse_list(&String::from_utf8_lossy(value))
}

/// A boolean provider parameter: false for `no`, `false`, `off`, and `0`
/// in any letter case, true for anything else.
fn truth(value: &[u8]) -> bool {
    ![&b"no"[..], b"false", b"off", b"0"]
        .iter()
        .any(|word| word.eq_ignore_ascii_case(value))
}

/// `text` split at the first `separator`.
fn split(text: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|&byte| byte == separator)?;
    Some((&text[..at], &text[at + 1..]))
}

/// Why `-encopt` stops the key from being written, found when it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncoptError {
    /// A value with no `:`, which the oracle reports on its own line.
    MissingValue(Vec<u8>),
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
    /// Whether the last `-propquery` matches no decoder, so that no key
    /// file reads.
    undecodable: bool,
    /// Whether the base provider is loaded without the default one, so
    /// that only the keys [`KeyCodecs::decodes_alone`] names read.
    base_alone: bool,
}

impl KeyCodecs {
    /// Applies `-propquery QUERY`, under which the oracle fetches the
    /// decoders and the file store that read every key file: when it
    /// matches none of them, a key file read later does not open.
    pub fn propquery(&mut self, query: &[u8]) {
        self.undecodable =
            !crate::commands::params::matches(query, crate::commands::params::CODECS);
    }

    /// Whether key files read: no `-propquery` keeps the decoders from
    /// being fetched.
    pub fn decodable(&self) -> bool {
        !self.undecodable
    }

    /// Applies the providers `-provider` loaded: the base provider alone
    /// decodes a key file, but has no key manager to hold most keys in.
    pub fn providers(&mut self, providers: &crate::commands::params::Providers) {
        self.base_alone = !providers.has_default();
    }

    /// Whether the base provider is loaded without the default one.
    pub fn base_alone(&self) -> bool {
        self.base_alone
    }

    /// Whether a key of `algorithm` reads under the base provider alone,
    /// as 4.1.1 reads it there: an unencrypted PKCS#8 key of a family it
    /// still holds without a key manager, and whose public key it can
    /// work out without a digest. An Ed25519 or Ed448 key needs SHA-512 or
    /// SHAKE256 for that, and the post-quantum families have no such
    /// holder; a key in any other form, or encrypted, does not read.
    pub fn decodes_alone(algorithm: KeyAlgorithm) -> bool {
        matches!(
            algorithm,
            KeyAlgorithm::Rsa
                | KeyAlgorithm::RsaPss
                | KeyAlgorithm::Ec
                | KeyAlgorithm::X25519
                | KeyAlgorithm::X448
                | KeyAlgorithm::Dh
                | KeyAlgorithm::Dhx
        )
    }

    /// Applies one `-provparam` value, `[provider:]name=value`.
    ///
    /// # Errors
    ///
    /// The line the oracle prints after the command name: for a value with
    /// no `=` or no name, or a provider other than `default`.
    pub fn provparam(&mut self, text: &[u8]) -> Result<(), Vec<u8>> {
        let malformed = || [b"malformed '-provparam' option value: '", text, b"'"].concat();
        let (key, value) = split(text, b'=').ok_or_else(malformed)?;
        let (provider, name) = split(key, b':').unwrap_or((b"", key));
        let name = name.trim_ascii();
        if name.is_empty() {
            return Err(malformed());
        }
        if !provider.is_empty() && provider != b"default" {
            return Err([b"No provider named '", provider, b"' is loaded"].concat());
        }
        let value = value.trim_ascii();
        if let Some(name) = name.strip_prefix(b"ml-kem.") {
            self.ml_kem.set(name, value);
        } else if let Some(name) = name.strip_prefix(b"ml-dsa.") {
            self.ml_dsa.set(name, value);
        }
        Ok(())
    }

    /// Applies one `-encopt` value, `name:value`. An error is kept and
    /// reported when the key is written, as the oracle reports it.
    pub fn encopt(&mut self, text: &[u8]) {
        let Some((name, value)) = split(text, b':') else {
            self.encopt_error = Some(EncoptError::MissingValue(text.to_vec()));
            return;
        };
        if name != b"output_formats" {
            self.encopt_error = Some(EncoptError::UnknownName);
        } else if !value.is_empty() {
            self.encopt_formats = Some(format_list(value));
        }
    }

    /// Why the private key cannot be written, if `-encopt` said so.
    pub fn encopt_error(&self) -> Option<&EncoptError> {
        self.encopt_error.as_ref()
    }

    /// How a key of `algorithm` is read. An encrypted key may ask for as
    /// many PBKDF2 iterations as OpenSSL reads, 2^31 - 1, rather than the
    /// library's default limit: the user chose the file.
    pub fn decode_options(&self, algorithm: KeyAlgorithm) -> DecodeOptions {
        let mut options = match algorithm {
            KeyAlgorithm::MlKem(_) => self.ml_kem.decode.clone(),
            KeyAlgorithm::MlDsa(_) => self.ml_dsa.decode.clone(),
            _ => DecodeOptions::default(),
        };
        options.max_iterations = MAX_ITERATIONS;
        options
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
    fn encrypted_keys_take_as_many_iterations_as_openssl_reads() {
        let codecs = KeyCodecs::default();
        assert_eq!(codecs.decode_options(ML_DSA).max_iterations, (1 << 31) - 1);
        assert_eq!(
            codecs.decode_options(KeyAlgorithm::Rsa).max_iterations,
            (1 << 31) - 1
        );
    }

    #[test]
    fn only_four_words_are_false() {
        let falses: Vec<&str> = ["no", "NO", "False", "off", "0", "00", "n", "", "yes", "2"]
            .into_iter()
            .filter(|word| !truth(word.as_bytes()))
            .collect();
        assert_eq!(falses, ["no", "NO", "False", "off", "0"]);
    }

    #[test]
    fn each_family_has_its_own_parameters() {
        let mut codecs = KeyCodecs::default();
        assert_eq!(codecs.provparam(b"ml-dsa.retain_seed=no"), Ok(()));
        assert_eq!(
            codecs.provparam(b"default:ml-kem.output_formats=seed-only"),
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
            codecs.provparam(b"bogus"),
            Err(b"malformed '-provparam' option value: 'bogus'".to_vec())
        );
        assert_eq!(
            codecs.provparam(b"=x"),
            Err(b"malformed '-provparam' option value: '=x'".to_vec())
        );
        assert_eq!(
            codecs.provparam(b"x:a=b"),
            Err(b"No provider named 'x' is loaded".to_vec())
        );
        assert_eq!(codecs.provparam(b"bogus=1"), Ok(()));
        assert_eq!(codecs.provparam(b":ml-dsa.retain_seed=no"), Ok(()));
        assert!(!codecs.encode_options(ML_DSA).retain_seed);
    }

    #[test]
    fn encopt_overrides_retain_seed_and_keeps_its_errors() {
        let mut codecs = KeyCodecs::default();
        assert_eq!(codecs.provparam(b"ml-dsa.retain_seed=no"), Ok(()));
        codecs.encopt(b"output_formats:seed-only");
        let options = codecs.encode_options(ML_DSA);
        assert_eq!(
            (
                options.output_formats.as_slice(),
                options.retain_seed,
                codecs.encopt_error()
            ),
            (&[MlKeyFormat::SeedOnly][..], true, None)
        );
        codecs.encopt(b"output_formats=seed-only");
        assert_eq!(
            codecs.encopt_error(),
            Some(&EncoptError::MissingValue(
                b"output_formats=seed-only".to_vec()
            ))
        );
    }
}
