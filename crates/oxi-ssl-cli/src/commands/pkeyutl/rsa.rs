//! RSA encryption and decryption for `pkeyutl -encrypt` and `-decrypt`
//! (EVP_ASYM_CIPHER-RSA(7)).
//!
//! The settings are taken as the oracle sets them: `rsa_padding_mode`
//! takes any value and only `pkcs1`, `oaep`, and `none` encrypt; the
//! digests must be names the oracle knows, SHAKE included, which then fail
//! in OAEP; the label is hex. Every failure of the operation is one line,
//! `Public Key operation error`, as the oracle's are, so the command cannot
//! tell a padding failure from any other. PKCS#1 v1.5 decryption uses
//! implicit rejection unless `rsa_pkcs1_implicit_rejection:0`, and the
//! library decodes every padding in time that depends on the lengths only.

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkey::rsa::{OaepParams, RsaPrivateKey, RsaPublicKey};
use oxi_ssl::rand::Rng;
use zeroize::Zeroizing;

use crate::keys::{int_value, text_or_hex};

/// The padding `rsa_padding_mode` names when the operation runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Padding {
    Pkcs1,
    Oaep,
    None,
}

/// The settings of an RSA encryption or decryption.
#[derive(Debug, Default)]
pub(super) struct CipherParams {
    /// `rsa_padding_mode` as given; PKCS#1 v1.5 when unset.
    padding: Option<Vec<u8>>,
    /// `rsa_oaep_md` or `digest`: OAEP's label hash, SHA-1 when unset.
    oaep_digest: Option<Algorithm>,
    /// `rsa_mgf1_md`: MGF1's hash, the label hash when unset.
    mgf1_digest: Option<Algorithm>,
    /// `rsa_oaep_label`, from hex.
    label: Vec<u8>,
    /// `rsa_pkcs1_implicit_rejection:0`.
    explicit_rejection: bool,
}

/// A digest name the oracle knows, an XOF included.
fn known_digest(value: &[u8]) -> Option<Algorithm> {
    std::str::from_utf8(value)
        .ok()
        .and_then(Algorithm::from_name)
}

impl CipherParams {
    /// Sets `name` to `value`. `None` for a name or value the oracle
    /// refuses when it is set.
    pub(super) fn set(&mut self, name: &[u8], value: &[u8]) -> Option<()> {
        match name {
            b"rsa_padding_mode" => self.padding = Some(value.to_vec()),
            // `digest` is another name for the label hash.
            b"rsa_oaep_md" | b"digest" => self.oaep_digest = Some(known_digest(value)?),
            b"rsa_mgf1_md" => self.mgf1_digest = Some(known_digest(value)?),
            b"rsa_oaep_label" => self.label = text_or_hex(true, value)?.to_vec(),
            b"rsa_pkcs1_implicit_rejection" => self.explicit_rejection = int_value(value)? == 0,
            _ => return None,
        }
        Some(())
    }

    /// The padding, or `None` for a mode that does not encrypt.
    fn padding(&self) -> Option<Padding> {
        match self.padding.as_deref() {
            None | Some(b"pkcs1") => Some(Padding::Pkcs1),
            Some(b"oaep") => Some(Padding::Oaep),
            Some(b"none") => Some(Padding::None),
            Some(_) => None,
        }
    }

    fn oaep(&self) -> OaepParams<'_> {
        let digest = self.oaep_digest.unwrap_or(Algorithm::Sha1);
        OaepParams::new(digest)
            .with_mgf1_digest(self.mgf1_digest.unwrap_or(digest))
            .with_label(&self.label)
    }
}

/// `message` encrypted to `key`, or `None` when the padding or the message
/// does not fit. With no padding the message must be exactly the modulus
/// length and below it.
pub(super) fn encrypt(
    key: &RsaPublicKey,
    params: &CipherParams,
    message: &[u8],
    rng: &mut impl Rng,
) -> Option<Vec<u8>> {
    match params.padding()? {
        Padding::Pkcs1 => key.encrypt_pkcs1v15(message, rng).ok(),
        Padding::Oaep => key.encrypt_oaep(&params.oaep(), message, rng).ok(),
        Padding::None => key.verify_raw(message).ok(),
    }
}

/// `ciphertext` decrypted with `key`, or `None` for every way it can fail,
/// so the caller says one thing for all of them. PKCS#1 v1.5 with implicit
/// rejection gives a synthetic message for a bad padding, as the oracle
/// does; with no padding the whole block comes back, the modulus length.
pub(super) fn decrypt(
    key: &RsaPrivateKey,
    params: &CipherParams,
    ciphertext: &[u8],
    rng: &mut impl Rng,
) -> Option<Zeroizing<Vec<u8>>> {
    match params.padding()? {
        Padding::Pkcs1 if params.explicit_rejection => key
            .decrypt_pkcs1v15_explicit_rejection(ciphertext, rng)
            .ok(),
        Padding::Pkcs1 => key.decrypt_pkcs1v15(ciphertext, rng).ok(),
        Padding::Oaep => key.decrypt_oaep(&params.oaep(), ciphertext, rng).ok(),
        Padding::None => {
            if ciphertext.is_empty() || ciphertext.len() > key.public_key().size() {
                return None;
            }
            key.sign_raw(ciphertext, rng).ok().map(Zeroizing::new)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use oxi_ssl::hash::Algorithm;
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::rsa::{OaepParams, RsaPrivateKey};
    use oxi_ssl::rand::SystemRng;

    use super::{CipherParams, decrypt};
    use crate::commands::testing::run;

    /// The corpus's RSA-2048 key.
    fn key() -> RsaPrivateKey {
        corpus_key("RSA.der")
    }

    /// A key of the corpus, by file name.
    fn corpus_key(name: &str) -> RsaPrivateKey {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("keys")
            .join(name);
        let der = std::fs::read(path).expect(name);
        match PrivateKey::from_der(&der).expect("reads") {
            PrivateKey::Rsa(key) => key,
            _ => panic!("not an RSA key"),
        }
    }

    /// The ciphertext of the block `em` under `key`, with no padding.
    fn raw(key: &RsaPrivateKey, em: &[u8]) -> Vec<u8> {
        key.public_key().verify_raw(em).expect("encrypts")
    }

    /// A PKCS#1 v1.5 block for a 2048-bit key, 00 02 PS 00 M with a
    /// 32-byte message, and each way its padding can be wrong.
    fn pkcs1_blocks() -> Vec<(&'static str, Vec<u8>)> {
        let good: Vec<u8> = [&[0x00, 0x02][..], &[0x5a; 221], &[0x00], &[0x41; 32]].concat();
        let changed = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut em = good.clone();
            f(&mut em);
            em
        };
        vec![
            ("good", good.clone()),
            ("first byte", changed(&|em| em[0] = 0x01)),
            ("block type 1", changed(&|em| em[1] = 0x01)),
            ("no separator", changed(&|em| em[223] = 0x5a)),
            ("seven bytes of padding", changed(&|em| em[9] = 0x00)),
        ]
    }

    /// An OAEP block under SHA-256 for a 2048-bit key, and each way its
    /// encoding can be wrong, made by decrypting a good ciphertext with no
    /// padding and changing the block.
    fn oaep_blocks(key: &RsaPrivateKey) -> Vec<(&'static str, Vec<u8>)> {
        let params = OaepParams::new(Algorithm::Sha256);
        let ciphertext = key
            .public_key()
            .encrypt_oaep_with_seed(&params, &[0x41; 32], &[0x17; 32])
            .expect("encrypts");
        let good = key.sign_raw(&ciphertext, &mut SystemRng).expect("decrypts");
        let changed = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut em = good.clone();
            f(&mut em);
            em
        };
        vec![
            ("good", good.clone()),
            ("first byte", changed(&|em| em[0] = 0x01)),
            ("label hash", changed(&|em| em[40] ^= 0x01)),
            ("last byte", changed(&|em| em[255] ^= 0x01)),
            ("masked seed", changed(&|em| em[5] ^= 0x80)),
        ]
    }

    fn params(opts: &[(&[u8], &[u8])]) -> CipherParams {
        let mut params = CipherParams::default();
        for (name, value) in opts {
            params.set(name, value).expect("sets");
        }
        params
    }

    /// How many decryptions of each ciphertext one trial times, interleaved.
    const RUNS: usize = 51;

    /// How many trials a padding gets before it counts as leaking. The
    /// fastest time of each side is kept across trials: noise only slows a
    /// run, so on a busy machine the two fastest times come closer as runs
    /// add up, while a real leak slows every run of the bad padding and
    /// keeps them [`BOUND`] apart however many there are.
    const TRIALS: usize = 20;

    /// The largest ratio of the two fastest times a trial allows.
    const BOUND: f64 = 1.5;

    /// The fastest of [`RUNS`] interleaved decryptions of the good
    /// ciphertext and of `bad`, each timed on its own.
    fn fastest(
        key: &RsaPrivateKey,
        params: &CipherParams,
        good: &[u8],
        bad: &[u8],
    ) -> (Duration, Duration) {
        let time = |ciphertext: &[u8], best: &mut Duration| {
            let start = Instant::now();
            let _ = std::hint::black_box(decrypt(key, params, ciphertext, &mut SystemRng));
            *best = (*best).min(start.elapsed());
        };
        let (mut fast_good, mut fast_bad) = (Duration::MAX, Duration::MAX);
        for _ in 0..RUNS {
            time(good, &mut fast_good);
            time(bad, &mut fast_bad);
        }
        (fast_good, fast_bad)
    }

    /// Every padding failure decrypts in the time a good padding takes,
    /// under PKCS#1 v1.5 with implicit rejection and without it, and under
    /// OAEP: the fastest of the interleaved runs of each, which noise on a
    /// busy machine only slows, differ by less than a factor of 1.5, and a
    /// padding fails only when the fastest of 20 trials of 51 runs each
    /// still do not. A bad padding that repeats the exponentiation fails,
    /// idle and under load.
    #[test]
    fn decryption_takes_as_long_whatever_the_padding_says() {
        padding_costs_no_time(&key());
    }

    /// The same for a 2048-bit key of three primes, whose private
    /// operation lifts its result through the third (RFC 8017, section
    /// 5.1.2).
    #[test]
    fn a_three_prime_decryption_takes_as_long_whatever_the_padding_says() {
        let key = corpus_key("RSA-3P.der");
        assert_eq!(key.prime_count(), 3);
        padding_costs_no_time(&key);
    }

    fn padding_costs_no_time(key: &RsaPrivateKey) {
        let pkcs1: Vec<_> = pkcs1_blocks()
            .into_iter()
            .map(|(what, em)| (what, raw(key, &em)))
            .collect();
        let oaep: Vec<_> = oaep_blocks(key)
            .into_iter()
            .map(|(what, em)| (what, raw(key, &em)))
            .collect();
        let runs = [
            ("implicit", params(&[]), &pkcs1),
            (
                "explicit",
                params(&[(b"rsa_pkcs1_implicit_rejection", b"0")]),
                &pkcs1,
            ),
            (
                "oaep",
                params(&[(b"rsa_padding_mode", b"oaep"), (b"rsa_oaep_md", b"sha256")]),
                &oaep,
            ),
        ];
        for (mode, params, ciphertexts) in runs {
            let good = &ciphertexts[0].1;
            for (what, bad) in &ciphertexts[1..] {
                let (mut good_time, mut bad_time) = (Duration::MAX, Duration::MAX);
                let mut ratio = f64::INFINITY;
                for trial in 1..=TRIALS {
                    let (good_now, bad_now) = fastest(key, &params, good, bad);
                    good_time = good_time.min(good_now);
                    bad_time = bad_time.min(bad_now);
                    ratio = good_time.max(bad_time).as_secs_f64()
                        / good_time.min(bad_time).as_secs_f64();
                    eprintln!(
                        "{mode}, {what}, trial {trial}: good {good_time:?}, bad {bad_time:?}, ratio {ratio:.3}"
                    );
                    if ratio < BOUND {
                        break;
                    }
                }
                assert!(
                    ratio < BOUND,
                    "{mode}, {what}: after {TRIALS} trials the fastest good and bad decryptions, {good_time:?} and {bad_time:?}, are still {ratio:.3} apart"
                );
            }
        }
    }

    /// Each failure says the same one line, and the good ciphertext
    /// decrypts; with implicit rejection a bad padding decrypts to a
    /// synthetic message.
    #[test]
    fn every_padding_failure_gives_one_error() {
        let key = key();
        let dir = std::env::temp_dir().join(format!("oxi-pkeyutl-rsa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let key_path = dir.join("key.der");
        std::fs::write(&key_path, key_der()).expect("key");
        let key_arg = key_path.to_string_lossy().into_owned();
        let cases = [
            (vec![], pkcs1_blocks()),
            (
                vec!["-pkeyopt", "rsa_pkcs1_implicit_rejection:0"],
                pkcs1_blocks(),
            ),
            (
                vec![
                    "-pkeyopt",
                    "rsa_padding_mode:oaep",
                    "-pkeyopt",
                    "rsa_oaep_md:sha256",
                ],
                oaep_blocks(&key),
            ),
        ];
        for (opts, blocks) in cases {
            for (what, em) in blocks {
                let ct_path = dir.join("ct.bin");
                std::fs::write(&ct_path, raw(&key, &em)).expect("ct");
                let ct_arg = ct_path.to_string_lossy().into_owned();
                let mut args = vec!["pkeyutl", "-decrypt", "-inkey", &key_arg, "-in", &ct_arg];
                args.extend(&opts);
                let (code, out, err) = run(&args, b"");
                let implicit = opts.is_empty();
                match (what, implicit) {
                    ("good", _) => assert_eq!((code, err.as_str()), (0, ""), "{opts:?}"),
                    (_, true) => assert_eq!((code, err.as_str()), (0, ""), "{what}"),
                    _ => assert_eq!(
                        (code, out.as_str(), err.as_str()),
                        (1, "", "Public Key operation error\n"),
                        "{opts:?} {what}"
                    ),
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn key_der() -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("rust")
            .join("app-cases")
            .join("files")
            .join("keys")
            .join("RSA.der");
        std::fs::read(path).expect("RSA.der")
    }

    /// With no padding the ciphertext must be 1 to the modulus length
    /// bytes long: an empty one fails, as in both oracles, and is not read
    /// as zero.
    #[test]
    fn no_padding_refuses_an_empty_ciphertext() {
        let key = key();
        let none = params(&[(b"rsa_padding_mode", b"none")]);
        assert!(decrypt(&key, &none, &[], &mut SystemRng).is_none());
        assert!(decrypt(&key, &none, &[0; 257], &mut SystemRng).is_none());
        assert_eq!(
            decrypt(&key, &none, &[1], &mut SystemRng).map(|block| block.len()),
            Some(256)
        );
    }

    #[test]
    fn settings_are_checked_as_the_oracle_sets_them() {
        let mut params = CipherParams::default();
        assert!(params.set(b"rsa_padding_mode", b"bogus").is_some());
        assert!(params.set(b"rsa_oaep_md", b"shake128").is_some());
        assert!(params.set(b"rsa_oaep_md", b"bogus").is_none());
        assert!(params.set(b"rsa_oaep_label", b"0").is_none());
        assert!(params.set(b"rsa_oaep_label", b"").is_some());
        assert!(params.set(b"rsa_pss_saltlen", b"20").is_none());
        assert!(params.set(b"rsa_pkcs1_implicit_rejection", b"x").is_none());
    }
}
