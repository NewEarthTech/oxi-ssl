//! PKCS#8 and SubjectPublicKeyInfo for ML-KEM, ML-DSA, and SLH-DSA against
//! the committed oracle fixtures of OpenSSL 4.1.1 and 3.5.10.
//!
//! Every key file the oracles wrote reads back and writes again byte for
//! byte: `pub.der`, `pub.pem`, `priv.der`, `priv.pem`, and the six
//! `priv-<form>` encodings of each ML-KEM and ML-DSA set. The key made from
//! `seed.hex` writes `priv.der` by default. Reading each form with the
//! default options and writing it again gives the form the "Form read, form
//! written by default" table in docs/research/pqc-oracle.md names. The
//! `formats/` fixtures of `prefer_seed`, `retain_seed`, `output_formats`,
//! and `input_formats` come out the same, and the `errors/` key files are
//! refused. Each test counts the files it checked.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::pkcs::{
    DecodeOptions, EncodeOptions, Error, KeyAlgorithm, MlKeyFormat, PrivateKey, PublicKey,
};
use oxi_ssl::pkey::{ml_dsa, ml_kem, slh_dsa};
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::vectors_dir;

/// The oracle releases whose fixtures are committed.
const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// The table "Form read, form written by default" of pqc-oracle.md.
const DEFAULT_FORMS: [(MlKeyFormat, MlKeyFormat); 6] = [
    (MlKeyFormat::SeedPriv, MlKeyFormat::SeedPriv),
    (MlKeyFormat::SeedOnly, MlKeyFormat::SeedPriv),
    (MlKeyFormat::PrivOnly, MlKeyFormat::PrivOnly),
    (MlKeyFormat::OqsKeypair, MlKeyFormat::PrivOnly),
    (MlKeyFormat::BareSeed, MlKeyFormat::SeedPriv),
    (MlKeyFormat::BarePriv, MlKeyFormat::PrivOnly),
];

fn oracle_dir(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version)
}

fn key_dir(version: &str, algorithm: KeyAlgorithm) -> PathBuf {
    oracle_dir(version).join("keys").join(algorithm.name())
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn is_ml(algorithm: KeyAlgorithm) -> bool {
    matches!(algorithm, KeyAlgorithm::MlKem(_) | KeyAlgorithm::MlDsa(_))
}

/// The 18 post-quantum parameter sets.
fn post_quantum() -> impl Iterator<Item = KeyAlgorithm> {
    KeyAlgorithm::all()
        .filter(|algorithm| is_ml(*algorithm) || matches!(algorithm, KeyAlgorithm::SlhDsa(_)))
}

/// The key `genpkey -pkeyopt hexseed:` makes from `seed`.
fn key_from_seed(algorithm: KeyAlgorithm, seed: &[u8]) -> PrivateKey {
    match algorithm {
        KeyAlgorithm::MlKem(set) => {
            let seed = seed.try_into().expect("an ML-KEM seed is 64 bytes");
            ml_kem::DecapsulationKey::from_seed(set, seed).into()
        }
        KeyAlgorithm::MlDsa(set) => {
            let seed = seed.try_into().expect("an ML-DSA seed is 32 bytes");
            ml_dsa::SigningKey::from_seed(set, seed).into()
        }
        KeyAlgorithm::SlhDsa(set) => {
            let n = set.n();
            slh_dsa::SigningKey::from_seeds(set, &seed[..n], &seed[n..2 * n], &seed[2 * n..])
                .expect("an SLH-DSA seed is 3n bytes")
                .into()
        }
        other => panic!("{other} has no seed"),
    }
}

fn seed(version: &str, algorithm: KeyAlgorithm) -> Vec<u8> {
    let path = key_dir(version, algorithm).join("seed.hex");
    let text = read(&path);
    hex(String::from_utf8_lossy(&text).trim()).expect("seed.hex is hex")
}

fn only(format: MlKeyFormat) -> EncodeOptions {
    let mut options = EncodeOptions::default();
    options.output_formats = vec![format];
    options
}

/// Reads one private-key file, DER or PEM, and writes it back in `format`
/// (or by default when `format` is `None`).
fn private_round_trip(path: &Path, format: Option<MlKeyFormat>) -> (PrivateKey, Vec<u8>) {
    let bytes = read(path);
    let pem = path.extension().is_some_and(|ext| ext == "pem");
    let key = if pem {
        PrivateKey::from_pem(&bytes)
    } else {
        PrivateKey::from_der(&bytes)
    }
    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let options = format.map_or_else(EncodeOptions::default, only);
    let written = if pem {
        key.to_pem_with(&options).map(|pem| pem.as_bytes().to_vec())
    } else {
        key.to_der_with(&options).map(|der| der.to_vec())
    }
    .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    assert!(written == bytes, "{} does not write back", path.display());
    (key, bytes)
}

#[test]
fn key_files_round_trip_byte_for_byte() {
    for version in VERSIONS {
        let mut files = 0;
        for algorithm in post_quantum() {
            let dir = key_dir(version, algorithm);
            let der = read(&dir.join("pub.der"));
            let public = PublicKey::from_der(&der).expect("pub.der");
            assert_eq!(public.algorithm(), algorithm);
            assert_eq!(public.to_der(), der, "{algorithm} pub.der");
            let pem = read(&dir.join("pub.pem"));
            let from_pem = PublicKey::from_pem(&pem).expect("pub.pem");
            assert_eq!(from_pem.to_pem().as_bytes(), pem, "{algorithm} pub.pem");
            assert_eq!(from_pem, public);
            files += 2;

            let mut names = vec![(String::from("priv"), None)];
            if is_ml(algorithm) {
                names.extend(MlKeyFormat::ALL.map(|f| (format!("priv-{f}"), Some(f))));
            }
            for (name, format) in names {
                for extension in ["der", "pem"] {
                    let path = dir.join(format!("{name}.{extension}"));
                    let (key, _) = private_round_trip(&path, format);
                    assert_eq!(key.algorithm(), algorithm);
                    assert_eq!(key.public_key(), public, "{}", path.display());
                    files += 1;
                }
            }
        }
        // 18 sets with four files each, and 6 forms in DER and PEM for the
        // six ML-KEM and ML-DSA sets.
        assert_eq!(files, 18 * 4 + 6 * 6 * 2, "{version}");
        eprintln!("{version}: {files} post-quantum key files round-trip");
    }
}

#[test]
fn keys_from_seeds_encode_as_the_oracle_wrote_them() {
    for version in VERSIONS {
        let mut files = 0;
        for algorithm in post_quantum() {
            let dir = key_dir(version, algorithm);
            let key = key_from_seed(algorithm, &seed(version, algorithm));
            assert_eq!(*key.to_der(), read(&dir.join("priv.der")), "{algorithm}");
            assert_eq!(
                key.to_pem().as_bytes(),
                read(&dir.join("priv.pem")),
                "{algorithm}"
            );
            let public = key.public_key();
            assert_eq!(public.to_der(), read(&dir.join("pub.der")), "{algorithm}");
            assert_eq!(
                public.to_pem().as_bytes(),
                read(&dir.join("pub.pem")),
                "{algorithm}"
            );
            files += 4;
            if is_ml(algorithm) {
                for format in MlKeyFormat::ALL {
                    let path = dir.join(format!("priv-{format}.der"));
                    let der = key
                        .to_der_with(&only(format))
                        .expect("a seeded key writes every form");
                    assert_eq!(*der, read(&path), "{}", path.display());
                    files += 1;
                }
            }
        }
        assert_eq!(files, 18 * 4 + 6 * 6, "{version}");
        eprintln!("{version}: {files} key files written from seed.hex match");
    }
}

#[test]
fn default_forms_follow_the_oracle_table() {
    for version in VERSIONS {
        let mut files = 0;
        for algorithm in post_quantum().filter(|a| is_ml(*a)) {
            let dir = key_dir(version, algorithm);
            for (read_form, written_form) in DEFAULT_FORMS {
                let input = read(&dir.join(format!("priv-{read_form}.der")));
                let key = PrivateKey::from_der(&input).expect("every form reads by default");
                let expected = read(&dir.join(format!("priv-{written_form}.der")));
                assert_eq!(*key.to_der(), expected, "{algorithm} {read_form}");
                files += 1;
            }
        }
        // The oracle's own re-encodings of each form, for one set of each.
        for name in ["ML-DSA-44", "ML-KEM-512"] {
            let algorithm = KeyAlgorithm::from_name(name).expect("a known set");
            for (read_form, _) in DEFAULT_FORMS {
                let input =
                    read(&key_dir(version, algorithm).join(format!("priv-{read_form}.der")));
                let key = PrivateKey::from_der(&input).expect("every form reads by default");
                let path = oracle_dir(version).join(format!("formats/{name}-read-{read_form}.der"));
                assert_eq!(*key.to_der(), read(&path), "{}", path.display());
                files += 1;
            }
        }
        assert_eq!(files, 6 * 6 + 2 * 6, "{version}");
        eprintln!("{version}: {files} default re-encodings match the table");
    }
}

/// The exit status a recorded oracle run gave.
fn recorded_exit(path: &Path) -> String {
    let text = String::from_utf8(read(path)).expect("UTF-8");
    text.lines()
        .find_map(|line| line.strip_prefix("exit: "))
        .unwrap_or_else(|| panic!("{}: no exit line", path.display()))
        .to_string()
}

#[test]
fn format_options_match_the_oracle() {
    let dsa = KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44);
    let kem = KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512);
    for version in VERSIONS {
        let formats = oracle_dir(version).join("formats");
        let dsa_dir = key_dir(version, dsa);
        let mut files = 0;
        let fixture = |name: &str| read(&formats.join(name));

        let mut prefer_expanded = DecodeOptions::default();
        prefer_expanded.prefer_seed = false;
        let key = PrivateKey::from_pem_with(
            &read(&dsa_dir.join("priv.pem")),
            &prefer_expanded,
            &mut SystemRng,
        )
        .expect("prefer_seed=no");
        assert_eq!(*key.to_der(), fixture("ml-dsa-44-prefer-seed-no.der"));
        files += 1;

        let mut no_seed = EncodeOptions::default();
        no_seed.retain_seed = false;
        for (algorithm, name) in [
            (dsa, "ml-dsa-44-retain-seed-no.der"),
            (kem, "ml-kem-512-retain-seed-no.der"),
        ] {
            let key = key_from_seed(algorithm, &seed(version, algorithm));
            assert_eq!(
                *key.to_der_with(&no_seed).expect("priv-only"),
                fixture(name)
            );
            files += 1;
        }

        let seeded = PrivateKey::from_pem(&read(&dsa_dir.join("priv.pem"))).expect("priv.pem");
        no_seed.output_formats = MlKeyFormat::parse_list("seed-only,priv-only");
        let der = seeded.to_der_with(&no_seed).expect("priv-only");
        assert_eq!(*der, fixture("ml-dsa-44-retain-seed-no-list.der"));
        files += 1;

        let unseeded = PrivateKey::from_pem(&read(&dsa_dir.join("priv-priv-only.pem")))
            .expect("priv-priv-only.pem");
        let list = only(MlKeyFormat::SeedOnly);
        let mut fallback = list.clone();
        fallback.output_formats.push(MlKeyFormat::PrivOnly);
        let der = unseeded.to_der_with(&fallback).expect("priv-only");
        assert_eq!(*der, fixture("ml-dsa-44-seed-only-then-priv-only.der"));
        files += 1;

        // Without a fallback the list writes nothing, in both versions.
        assert!(matches!(
            unseeded.to_der_with(&list),
            Err(Error::NoOutputFormat)
        ));
        assert_eq!(
            recorded_exit(&formats.join("ml-dsa-44-seed-only-without-seed.txt")),
            "1"
        );
        let mut unknown = EncodeOptions::default();
        unknown.output_formats = MlKeyFormat::parse_list("bogus");
        assert!(matches!(
            seeded.to_der_with(&unknown),
            Err(Error::NoOutputFormat)
        ));
        assert_eq!(
            recorded_exit(&formats.join("ml-dsa-44-unknown-output-format.txt")),
            "1"
        );
        files += 2;

        // 4.1.1's `-encopt output_formats:seed-only` overrides retain_seed=no,
        // which `retain_seed` left true stands for; 3.5.10 has no -encopt.
        let encopt = formats.join("ml-dsa-44-encopt-seed-only.der");
        if version == "4.1.1" {
            let key = key_from_seed(dsa, &seed(version, dsa));
            assert_eq!(*key.to_der_with(&list).expect("seed-only"), read(&encopt));
            files += 1;
        } else {
            assert!(!encopt.exists());
            assert_eq!(recorded_exit(&formats.join("ml-dsa-44-encopt.txt")), "1");
        }

        for (algorithm, enabled, input, record) in [
            (
                dsa,
                "seed-only",
                "priv-priv-only.pem",
                "ml-dsa-44-input-format-disabled.txt",
            ),
            (
                kem,
                "seed-priv",
                "priv-seed-only.pem",
                "ml-kem-512-input-format-disabled.txt",
            ),
        ] {
            let mut options = DecodeOptions::default();
            options.input_formats = MlKeyFormat::parse_list(enabled);
            let pem = read(&key_dir(version, algorithm).join(input));
            assert!(matches!(
                PrivateKey::from_pem_with(&pem, &options, &mut SystemRng),
                Err(Error::FormatDisabled)
            ));
            assert!(PrivateKey::from_pem(&pem).is_ok());
            assert_eq!(recorded_exit(&formats.join(record)), "1");
            files += 1;
        }
        let expected = if version == "4.1.1" { 10 } else { 9 };
        assert_eq!(files, expected, "{version}");
        eprintln!("{version}: {files} format-option fixtures match");
    }
}

#[test]
fn bad_key_files_are_refused() {
    for version in VERSIONS {
        let errors = oracle_dir(version).join("errors");
        let mut files = 0;

        let mismatch = read(&errors.join("input-seed-mismatch.der"));
        assert!(matches!(
            PrivateKey::from_der(&mismatch),
            Err(Error::KeyMismatch)
        ));
        let mut prefer_expanded = DecodeOptions::default();
        prefer_expanded.prefer_seed = false;
        // With prefer_seed=no the oracle loads the expanded key instead.
        assert!(PrivateKey::from_der_with(&mismatch, &prefer_expanded, &mut SystemRng).is_ok());
        assert!(matches!(
            PrivateKey::from_der(&read(&errors.join("input-truncated.der"))),
            Err(Error::Der(_))
        ));
        // The truncated PEM is whole base64 around a truncated DER.
        assert!(matches!(
            PrivateKey::from_pem(&read(&errors.join("input-truncated.pem"))),
            Err(Error::Der(_))
        ));
        assert!(matches!(
            PrivateKey::from_pem(&read(&errors.join("input-bad-base64.pem"))),
            Err(Error::Pem(_))
        ));
        for name in [
            "pkey-seed-mismatch.txt",
            "pkey-truncated-der.txt",
            "pkey-truncated-pem.txt",
            "pkey-bad-base64.txt",
            "pkey-public-as-private.txt",
        ] {
            assert_eq!(recorded_exit(&errors.join(name)), "1", "{name}");
        }
        files += 4;

        for algorithm in post_quantum() {
            let dir = key_dir(version, algorithm);
            assert!(PrivateKey::from_der(&read(&dir.join("pub.der"))).is_err());
            assert!(matches!(
                PrivateKey::from_pem(&read(&dir.join("pub.pem"))),
                Err(Error::MissingPemBlock)
            ));
            assert!(PublicKey::from_der(&read(&dir.join("priv.der"))).is_err());
            assert!(matches!(
                PublicKey::from_pem(&read(&dir.join("priv.pem"))),
                Err(Error::MissingPemBlock)
            ));
            files += 4;
        }
        assert_eq!(files, 4 + 18 * 4, "{version}");
        eprintln!("{version}: {files} bad or misplaced key files refused");
    }
}

/// The checks an expanded ML key allows on a `seed-priv` input when the
/// seed is not preferred, and the SLH-DSA root check.
#[test]
fn inconsistent_keys_are_refused() {
    let version = VERSIONS[0];
    let kem = KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512);
    let der = read(&key_dir(version, kem).join("priv.der"));
    let mut prefer_expanded = DecodeOptions::default();
    prefer_expanded.prefer_seed = false;

    // The last byte is z's, which the seed's second half repeats.
    let mut bad_z = der.clone();
    *bad_z.last_mut().expect("not empty") ^= 1;
    assert!(matches!(
        PrivateKey::from_der(&bad_z),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        PrivateKey::from_der_with(&bad_z, &prefer_expanded, &mut SystemRng),
        Err(Error::KeyMismatch)
    ));

    // d, the seed's first byte here, is not in the expanded key.
    let seed_at = der.len() - ml_kem::ParameterSet::MlKem512.decapsulation_key_len() - 4 - 64;
    let mut bad_d = der.clone();
    bad_d[seed_at] ^= 1;
    assert!(matches!(
        PrivateKey::from_der(&bad_d),
        Err(Error::KeyMismatch)
    ));
    let key = PrivateKey::from_der_with(&bad_d, &prefer_expanded, &mut SystemRng)
        .expect("expanded key loads");
    assert_eq!(
        *key.to_der(),
        read(&key_dir(version, kem).join("priv-priv-only.der"))
    );

    let slh = KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_128s);
    let mut bad_root = read(&key_dir(version, slh).join("priv.der"));
    *bad_root.last_mut().expect("not empty") ^= 1;
    assert!(matches!(
        PrivateKey::from_der(&bad_root),
        Err(Error::KeyMismatch)
    ));
}
