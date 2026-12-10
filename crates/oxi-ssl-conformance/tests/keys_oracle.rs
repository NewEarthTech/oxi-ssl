//! Key files oxi-ssl writes, read by each `openssl` oracle from
//! `oracles()`, and hand-built key files that probe what each side reads.
//!
//! `round_trips_through_every_oracle` makes one key of every algorithm,
//! curve, and post-quantum parameter set here, plus a P-256 key with a
//! compressed point and one written without its public key, and writes each
//! as PKCS#8 and SPKI, DER and PEM, and each ML-KEM and ML-DSA key in all
//! six forms. Each oracle reads every file with `pkey`, gives the same
//! public key through `pkey -pubout`, and rewrites the PEM key, and each ML
//! form under its own `output_formats`, to the same bytes.
//!
//! `traditional_and_rsa_keys_round_trip_through_every_oracle` does the
//! same for RSA and RSA-PSS keys and EC keys in SEC1: each oracle checks
//! them with `pkey -check`, reads their PKCS#1 and SEC1 forms, and writes
//! those forms the same as oxi-ssl. `encrypted_keys_round_trip_through_every_oracle`
//! encrypts every key under each cipher, PRF, and a few iteration counts:
//! the oracle decrypts oxi-ssl's files, oxi-ssl decrypts the oracle's, and
//! each refuses a wrong passphrase. `sec1_key_files_round_trip_byte_for_byte`
//! reads the oracles' SEC1 fixtures.
//!
//! The edge cases are the `live` rows of docs/research/key-formats.md,
//! among them every input the two reviews of the PKCS#8 layer built: the
//! container's versions and fields, its attributes, its BER encodings,
//! parameters, trailing bytes, EC scalars, curves and point forms, the ML-KEM and ML-DSA forms,
//! and an ML-KEM key crafted to pass a pairwise test with a fixed message;
//! then the PBES2 parameters and ciphertexts of encrypted keys, their
//! iteration counts and padding, bare SEC1 keys, PKCS#1 keys whose parts do
//! not fit or outgrow the modulus, and the `rsaEncryption` and RSA-PSS
//! identifiers. Where 3.5.10 and 4.1.1 differ the case records both.
//! `crafted_slow_files_are_refused_quickly` times the cases that once held
//! the reader for minutes or hours.
//! Each case records oxi-ssl's result, down to the error, and whether the
//! oracle reads it. The inputs are built here from constants and committed
//! fixtures, so `edge_cases_read_as_recorded` checks oxi-ssl's results on
//! every run, with or without an oracle, and
//! `oracles_read_edge_cases_as_recorded` checks the oracle's verdict on the
//! same bytes against every oracle from `oracles()`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use std::num::NonZeroU32;

use oxi_ssl::asn1::{Class, Error as DerError, Integer, ObjectIdentifier, Reader, Tag};
use oxi_ssl::hash::Algorithm as HashAlgorithm;
use oxi_ssl::pkcs::{
    DecodeOptions, EncodeOptions, EncryptOptions, EncryptedPrivateKeyInfo, Error, KeyAlgorithm,
    MlKeyFormat, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, PointFormat, PrivateKey, PrivateKeyInfo,
    PublicKey, RsaPssParameters,
};
use oxi_ssl::pkey::ec::{self, Curve};
use oxi_ssl::pkey::{ed448, ed25519, ml_dsa, ml_kem, rsa, slh_dsa, x448, x25519};
use oxi_ssl::rand::{Error as RandError, Rng, SystemRng};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, hex, oracles};

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

/// Runs `openssl` and returns its stdout, panicking unless it succeeds.
fn stdout(oracle: &Oracle, dir: &Path, args: &[&str]) -> Vec<u8> {
    let output = run(oracle, dir, args);
    assert!(
        output.status.success(),
        "{} {args:?} in {}: {}",
        oracle.version,
        dir.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn scratch(oracle: &Oracle, test: &str, name: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("keys_oracle")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test)
        .join(name);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// One key of each algorithm, curve, and parameter set, named for its
/// folder, plus two P-256 keys that keep a compressed point and that leave
/// the public key out.
fn keys() -> Vec<(String, PrivateKey)> {
    let mut rng = SystemRng;
    let mut keys: Vec<(String, PrivateKey)> = vec![
        (
            "X25519".into(),
            x25519::PrivateKey::generate(&mut rng).expect("rng").into(),
        ),
        (
            "X448".into(),
            x448::PrivateKey::generate(&mut rng).expect("rng").into(),
        ),
        (
            "ED25519".into(),
            ed25519::SigningKey::generate(&mut rng).expect("rng").into(),
        ),
        (
            "ED448".into(),
            ed448::SigningKey::generate(&mut rng).expect("rng").into(),
        ),
    ];
    for (name, curve) in [
        ("P-256", Curve::P256),
        ("P-384", Curve::P384),
        ("P-521", Curve::P521),
    ] {
        keys.push((
            name.into(),
            ec::PrivateKey::generate(curve, &mut rng)
                .expect("rng")
                .into(),
        ));
    }
    for (name, point_format, public_key_included) in [
        ("P-256-compressed", PointFormat::Compressed, true),
        ("P-256-no-public", PointFormat::Uncompressed, false),
    ] {
        let key = ec::PrivateKey::generate(Curve::P256, &mut rng).expect("rng");
        keys.push((
            name.into(),
            PrivateKey::Ec {
                key,
                point_format,
                public_key_included,
            },
        ));
    }
    for algorithm in KeyAlgorithm::all() {
        let key: PrivateKey = match algorithm {
            KeyAlgorithm::MlKem(set) => ml_kem::DecapsulationKey::generate(set, &mut rng)
                .expect("rng")
                .into(),
            KeyAlgorithm::MlDsa(set) => ml_dsa::SigningKey::generate(set, &mut rng)
                .expect("rng")
                .into(),
            KeyAlgorithm::SlhDsa(set) => slh_dsa::SigningKey::generate(set, &mut rng)
                .expect("rng")
                .into(),
            _ => continue,
        };
        keys.push((algorithm.name().into(), key));
    }
    keys
}

/// The `-provparam` prefix of an ML family, or `None` for other keys.
fn ml_family(algorithm: KeyAlgorithm) -> Option<&'static str> {
    match algorithm {
        KeyAlgorithm::MlKem(_) => Some("ml-kem"),
        KeyAlgorithm::MlDsa(_) => Some("ml-dsa"),
        _ => None,
    }
}

/// Checks one key against one oracle; returns the comparisons made.
fn check_key(oracle: &Oracle, name: &str, key: &PrivateKey) -> usize {
    let dir = scratch(oracle, "round_trips", name);
    let public = key.public_key();
    let public_der = public.to_der();
    write(&dir.join("priv.pem"), key.to_pem().as_bytes());
    write(&dir.join("priv.der"), &key.to_der());
    write(&dir.join("pub.pem"), public.to_pem().as_bytes());
    write(&dir.join("pub.der"), &public_der);
    let mut checked = 0;

    stdout(oracle, &dir, &["pkey", "-in", "priv.pem", "-noout"]);
    let derived = stdout(
        oracle,
        &dir,
        &["pkey", "-in", "priv.pem", "-pubout", "-outform", "DER"],
    );
    assert!(
        derived == public_der,
        "{name}: {} public key from priv.pem",
        oracle.version
    );
    let derived = stdout(
        oracle,
        &dir,
        &[
            "pkey", "-inform", "DER", "-in", "priv.der", "-pubout", "-outform", "DER",
        ],
    );
    assert!(
        derived == public_der,
        "{name}: {} public key from priv.der",
        oracle.version
    );
    for (file, form) in [("pub.pem", "PEM"), ("pub.der", "DER")] {
        let read = stdout(
            oracle,
            &dir,
            &[
                "pkey", "-pubin", "-inform", form, "-in", file, "-outform", "DER",
            ],
        );
        assert!(
            read == public_der,
            "{name}: {} reads {file}",
            oracle.version
        );
    }
    let rewritten = stdout(oracle, &dir, &["pkey", "-in", "priv.pem"]);
    assert!(
        rewritten == key.to_pem().as_bytes(),
        "{name}: {} rewrites priv.pem",
        oracle.version
    );
    checked += 5;

    if let Some(family) = ml_family(key.algorithm()) {
        for format in MlKeyFormat::ALL {
            let mut options = EncodeOptions::default();
            options.output_formats = vec![format];
            let der = key.to_der_with(&options).expect("a new key knows its seed");
            let file = format!("priv-{format}.der");
            write(&dir.join(&file), &der);
            let derived = stdout(
                oracle,
                &dir,
                &[
                    "pkey", "-inform", "DER", "-in", &file, "-pubout", "-outform", "DER",
                ],
            );
            assert!(
                derived == public_der,
                "{name}: {} public key from {file}",
                oracle.version
            );
            let param = format!("{family}.output_formats={format}");
            let rewritten = stdout(
                oracle,
                &dir,
                &[
                    "pkey",
                    "-provparam",
                    &param,
                    "-inform",
                    "DER",
                    "-in",
                    &file,
                    "-outform",
                    "DER",
                ],
            );
            assert!(
                rewritten == *der,
                "{name}: {} rewrites {file}",
                oracle.version
            );
            checked += 2;
        }
    }
    checked
}

#[test]
fn round_trips_through_every_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let keys = keys();
    assert_eq!(keys.len(), 9 + 18);
    for oracle in &oracles {
        let mut checked = 0;
        let mut files = 0;
        for (name, key) in &keys {
            let post_quantum = ml_family(key.algorithm()).is_some()
                || matches!(key.algorithm(), KeyAlgorithm::SlhDsa(_));
            if post_quantum && !oracle.at_least(3, 5) {
                eprintln!("SKIP: {} has no {name}", oracle.version);
                continue;
            }
            checked += check_key(oracle, name, key);
            files += if ml_family(key.algorithm()).is_some() {
                10
            } else {
                4
            };
        }
        // Five comparisons per key, and two for each of the six forms of
        // the six ML-KEM and ML-DSA keys.
        assert_eq!(checked, 27 * 5 + 6 * 6 * 2, "{}", oracle.version);
        eprintln!(
            "{}: {checked} comparisons over {files} key files written here",
            oracle.version
        );
    }
}

/// Whether an oracle reads a key file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Read,
    Refused,
    /// Read by 3.5, refused by 4.1.
    ReadBefore41,
}

impl Verdict {
    /// The verdict `oracle` gives.
    fn of(self, oracle: &Oracle) -> Self {
        match self {
            Self::ReadBefore41 if oracle.at_least(4, 1) => Refused,
            Self::ReadBefore41 => Read,
            verdict => verdict,
        }
    }
}

use Verdict::{Read, ReadBefore41, Refused};
use oxi_ssl_conformance::CommandDeadline;

/// The form of a hand-built key file, which says how each side reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// A PrivateKeyInfo: `PrivateKey::from_der_with`, `pkey`.
    Pkcs8,
    /// A SubjectPublicKeyInfo: `PublicKey::from_der`, `pkey -pubin`.
    Spki,
    /// An EncryptedPrivateKeyInfo under this passphrase:
    /// `PrivateKey::from_encrypted_der`, `pkey -passin`.
    Encrypted(&'static str),
    /// A SEC1 ECPrivateKey: `PrivateKey::from_sec1_der`, `pkey`.
    Sec1,
    /// A PKCS#1 RSAPrivateKey: `PrivateKey::from_pkcs1_der`, `pkey`.
    Pkcs1,
    /// A PKCS#1 RSAPublicKey: `PublicKey::from_pkcs1_der`, `rsa
    /// -RSAPublicKey_in`.
    Pkcs1Public,
}

/// One hand-built key file: oxi-ssl's result for it, down to the error, and
/// whether the oracle reads it.
struct Case {
    name: &'static str,
    der: Vec<u8>,
    form: Form,
    prefer_seed: bool,
    oxi: Result<(), Error>,
    oracle: Verdict,
}

impl Case {
    fn private(name: &'static str, der: Vec<u8>, oxi: Result<(), Error>, oracle: Verdict) -> Self {
        Self::of(Form::Pkcs8, name, der, oxi, oracle)
    }

    fn public(name: &'static str, der: Vec<u8>, oxi: Result<(), Error>, oracle: Verdict) -> Self {
        Self::of(Form::Spki, name, der, oxi, oracle)
    }

    fn of(
        form: Form,
        name: &'static str,
        der: Vec<u8>,
        oxi: Result<(), Error>,
        oracle: Verdict,
    ) -> Self {
        Self {
            name,
            der,
            form,
            prefer_seed: true,
            oxi,
            oracle,
        }
    }

    /// The case read with `prefer_seed=no`.
    fn without_prefer_seed(self) -> Self {
        Self {
            prefer_seed: false,
            ..self
        }
    }

    /// What oxi-ssl gives for the file.
    fn read(&self) -> Result<(), Error> {
        let mut options = DecodeOptions::default();
        options.prefer_seed = self.prefer_seed;
        match self.form {
            Form::Pkcs8 => PrivateKey::from_der_with(&self.der, &options, &mut SystemRng).map(drop),
            Form::Spki => PublicKey::from_der(&self.der).map(drop),
            Form::Encrypted(passphrase) => {
                PrivateKey::from_encrypted_der(&self.der, passphrase.as_bytes()).map(drop)
            }
            Form::Sec1 => PrivateKey::from_sec1_der(&self.der).map(drop),
            Form::Pkcs1 => PrivateKey::from_pkcs1_der(&self.der).map(drop),
            Form::Pkcs1Public => PublicKey::from_pkcs1_der(&self.der).map(drop),
        }
    }

    /// The `openssl` arguments that read the file as this form.
    fn oracle_args(&self, file: &str) -> Vec<String> {
        let mut args: Vec<String> = match self.form {
            Form::Pkcs1Public => vec!["rsa".into(), "-RSAPublicKey_in".into()],
            _ => vec!["pkey".into()],
        };
        args.extend(["-inform", "DER", "-in", file, "-noout"].map(String::from));
        match self.form {
            Form::Spki => args.push("-pubin".into()),
            Form::Encrypted(passphrase) => {
                args.extend(["-passin".into(), format!("pass:{passphrase}")]);
            }
            _ => {}
        }
        if !self.prefer_seed {
            args.extend(["-provparam", "ml-kem.prefer_seed=no"].map(String::from));
            args.extend(["-provparam", "ml-dsa.prefer_seed=no"].map(String::from));
        }
        args
    }
}

fn der(error: DerError) -> Result<(), Error> {
    Err(Error::Der(error))
}

fn unexpected(expected: Tag, found: Tag) -> Result<(), Error> {
    der(DerError::UnexpectedTag { expected, found })
}

/// One DER element: the identifier octet `tag`, the length in the fewest
/// octets, and `contents`. The cases are built with this rather than with
/// oxi-ssl's writer, so they do not depend on the code they test.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    match u8::try_from(contents.len()) {
        Ok(len) if len < 0x80 => der.push(len),
        _ => {
            let octets: Vec<u8> = contents
                .len()
                .to_be_bytes()
                .into_iter()
                .skip_while(|&octet| octet == 0)
                .collect();
            der.push(0x80 | octets.len() as u8);
            der.extend(octets);
        }
    }
    der.extend_from_slice(contents);
    der
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(oid: &ObjectIdentifier) -> Vec<u8> {
    tlv(0x06, oid.as_bytes())
}

fn integer(value: u8) -> Vec<u8> {
    assert!(value < 0x80, "a one-octet INTEGER");
    tlv(0x02, &[value])
}

/// A non-negative INTEGER of any size, in the fewest octets.
fn uint(value: u64) -> Vec<u8> {
    let octets = value.to_be_bytes();
    let zeros = octets
        .iter()
        .take_while(|&&octet| octet == 0)
        .count()
        .min(7);
    let mut contents = octets[zeros..].to_vec();
    if contents[0] & 0x80 != 0 {
        contents.insert(0, 0);
    }
    tlv(0x02, &contents)
}

/// BIT STRING contents with no unused bits.
fn bits(bytes: &[u8]) -> Vec<u8> {
    [&[0], bytes].concat()
}

/// An AlgorithmIdentifier with `parameters`, the DER of one element or
/// nothing.
fn algorithm(identifier: &ObjectIdentifier, parameters: &[u8]) -> Vec<u8> {
    seq(&[&oid(identifier), parameters])
}

/// A PrivateKeyInfo of `version` over the privateKey contents `key`, then
/// `fields`.
fn pkcs8(version: u8, algorithm: &[u8], key: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    seq(&[
        &integer(version),
        algorithm,
        &tlv(0x04, key),
        &fields.concat(),
    ])
}

fn spki(algorithm: &[u8], bit_string: &[u8]) -> Vec<u8> {
    seq(&[algorithm, &tlv(0x03, bit_string)])
}

fn fixture(path: &str) -> Vec<u8> {
    let path = vectors_dir().join("oracle/4.1.1/keys").join(path);
    fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

const ED25519_SEED: [u8; 32] = [7; 32];

/// PrivateKeyInfo and SubjectPublicKeyInfo themselves, around an Ed25519
/// key.
fn containers() -> Vec<Case> {
    let ed25519 = KeyAlgorithm::Ed25519.oid();
    let ed = algorithm(&ed25519, &[]);
    let null = algorithm(&ed25519, &[0x05, 0x00]);
    let key = tlv(0x04, &ED25519_SEED);
    let public = bits(
        ed25519::SigningKey::from_seed(&ED25519_SEED)
            .verifying_key()
            .as_bytes(),
    );
    let in_1 = tlv(0x81, &public);
    let v1 = pkcs8(0, &ed, &key, &[]);
    let spki_der = spki(&ed, &public);
    vec![
        Case::private("v1", v1.clone(), Ok(()), Read),
        Case::private(
            "v2 without a public key",
            pkcs8(1, &ed, &key, &[]),
            Ok(()),
            Read,
        ),
        Case::private(
            "v2 with its public key",
            pkcs8(1, &ed, &key, &[&in_1]),
            Ok(()),
            Read,
        ),
        Case::private(
            "v2 with another public key",
            pkcs8(1, &ed, &key, &[&tlv(0x81, &bits(&[1; 32]))]),
            Ok(()),
            Read,
        ),
        Case::private(
            "v2 with a 3-byte public key",
            pkcs8(1, &ed, &key, &[&tlv(0x81, &bits(&[1, 2, 3]))]),
            Ok(()),
            Read,
        ),
        Case::private(
            "v2, a public key with one unused bit",
            pkcs8(
                1,
                &ed,
                &key,
                &[&tlv(0x81, &[&[1], &public[1..32], &[2]].concat())],
            ),
            Ok(()),
            Read,
        ),
        Case::private(
            "v2, an empty public key",
            pkcs8(1, &ed, &key, &[&[0x81, 0x00]]),
            der(DerError::InvalidBitString),
            Refused,
        ),
        Case::private(
            "v2 with attributes and a public key",
            pkcs8(1, &ed, &key, &[&[0xa0, 0x00], &in_1]),
            Ok(()),
            Read,
        ),
        Case::private(
            "v1 with a public key",
            pkcs8(0, &ed, &key, &[&in_1]),
            Err(Error::UnsupportedVersion),
            Refused,
        ),
        Case::private(
            "version 2",
            pkcs8(2, &ed, &key, &[]),
            Err(Error::UnsupportedVersion),
            Refused,
        ),
        Case::private(
            "version 256",
            seq(&[&tlv(0x02, &[1, 0]), &ed, &tlv(0x04, &key)]),
            Err(Error::UnsupportedVersion),
            Refused,
        ),
        Case::private(
            "version 0 in two octets",
            seq(&[&tlv(0x02, &[0, 0]), &ed, &tlv(0x04, &key)]),
            der(DerError::InvalidInteger),
            Refused,
        ),
        Case::private(
            "v2, the public key before the attributes",
            pkcs8(1, &ed, &key, &[&in_1, &[0xa0, 0x00]]),
            der(DerError::TrailingData),
            Refused,
        ),
        Case::private(
            "v2, the public key as a constructed [1]",
            pkcs8(1, &ed, &key, &[&tlv(0xa1, &tlv(0x03, &public))]),
            Ok(()),
            Read,
        ),
        Case::private(
            "v2, a [2] after the public key",
            pkcs8(1, &ed, &key, &[&in_1, &[0x82, 0x00]]),
            der(DerError::TrailingData),
            Refused,
        ),
        Case::private(
            "NULL parameters",
            pkcs8(0, &null, &key, &[]),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::private(
            "an empty SEQUENCE as parameters",
            pkcs8(0, &algorithm(&ed25519, &[0x30, 0x00]), &key, &[]),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::private(
            "an unknown algorithm",
            pkcs8(
                0,
                &algorithm(&ObjectIdentifier::from_dotted("1.3.101.200"), &[]),
                &key,
                &[],
            ),
            Err(Error::UnknownAlgorithm),
            Refused,
        ),
        Case::private(
            "two zero bytes after the PrivateKeyInfo",
            [v1.as_slice(), &[0, 0]].concat(),
            der(DerError::TrailingData),
            Read,
        ),
        Case::private(
            "a newline after the PrivateKeyInfo",
            [v1.as_slice(), b"\n"].concat(),
            der(DerError::TrailingData),
            Read,
        ),
        Case::public("SPKI", spki_der.clone(), Ok(()), Read),
        Case::public(
            "SPKI with NULL parameters",
            spki(&null, &public),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::public(
            "two zero bytes after the SPKI",
            [spki_der.as_slice(), &[0, 0]].concat(),
            der(DerError::TrailingData),
            Read,
        ),
        Case::public(
            "SPKI without its BIT STRING",
            seq(&[&ed]),
            der(DerError::Truncated),
            Refused,
        ),
        Case::public(
            "SPKI whose algorithm is not a SEQUENCE",
            seq(&[&oid(&ed25519), &tlv(0x03, &public)]),
            unexpected(Tag::SEQUENCE, Tag::OBJECT_IDENTIFIER),
            Refused,
        ),
        Case::public(
            "SPKI with an empty algorithm",
            spki(&[0x30, 0x00], &public),
            der(DerError::Truncated),
            Refused,
        ),
        Case::public(
            "SPKI with an empty key",
            spki(&ed, &bits(&[])),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "SPKI with a 31-byte key",
            spki(&ed, &bits(&[9; 31])),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "SPKI with a 33-byte key",
            spki(&ed, &bits(&[9; 33])),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
    ]
}

/// The `[0]` attributes of a PrivateKeyInfo, a SET OF `SEQUENCE { type
/// OBJECT IDENTIFIER, values SET }` (RFC 5958 section 2, RFC 5912).
fn attributes() -> Vec<Case> {
    let ed = algorithm(&KeyAlgorithm::Ed25519.oid(), &[]);
    let key = tlv(0x04, &ED25519_SEED);
    let with = |attributes: &[u8]| pkcs8(0, &ed, &key, &[attributes]);
    let friendly_name = oid(&ObjectIdentifier::from_dotted("1.2.840.113549.1.9.20"));
    let local_key_id = oid(&ObjectIdentifier::from_dotted("1.2.840.113549.1.9.21"));
    let name = tlv(0x31, &tlv(0x1e, &[0, b'k']));
    let friendly = seq(&[&friendly_name, &name]);
    let id = seq(&[&local_key_id, &tlv(0x31, &tlv(0x04, &[1]))]);
    let one = |attribute: &[&[u8]]| tlv(0xa0, &seq(attribute));
    vec![
        Case::private("no attributes in [0]", with(&[0xa0, 0x00]), Ok(()), Read),
        Case::private(
            "one friendlyName attribute",
            with(&tlv(0xa0, &friendly)),
            Ok(()),
            Read,
        ),
        Case::private(
            "two attributes out of DER order",
            with(&tlv(0xa0, &[id.as_slice(), &friendly].concat())),
            Ok(()),
            Read,
        ),
        Case::private(
            "an attribute with an empty set of values",
            with(&one(&[&friendly_name, &[0x31, 0x00]])),
            Ok(()),
            Read,
        ),
        Case::private(
            "attributes as a primitive [0]",
            with(&[0x80, 0x00]),
            der(DerError::TrailingData),
            Read,
        ),
        Case::private(
            "[0] holding a cut-off BOOLEAN",
            with(&[0xa0, 0x03, 0x01, 0x02, 0x03]),
            der(DerError::Truncated),
            Refused,
        ),
        Case::private(
            "[0] holding an empty SEQUENCE",
            with(&[0xa0, 0x02, 0x30, 0x00]),
            der(DerError::Truncated),
            Refused,
        ),
        Case::private(
            "an attribute whose type is an INTEGER",
            with(&one(&[&integer(1), &name])),
            unexpected(Tag::OBJECT_IDENTIFIER, Tag::INTEGER),
            Refused,
        ),
        Case::private(
            "an attribute without values",
            with(&one(&[&friendly_name])),
            der(DerError::Truncated),
            Refused,
        ),
        Case::private(
            "attribute values in a SEQUENCE",
            with(&one(&[&friendly_name, &tlv(0x30, &tlv(0x1e, &[0, b'k']))])),
            unexpected(Tag::SET, Tag::SEQUENCE),
            Refused,
        ),
        Case::private(
            "an element after the values",
            with(&one(&[&friendly_name, &name, &[0x05, 0x00]])),
            der(DerError::TrailingData),
            Refused,
        ),
        Case::private(
            "a value that is not an element",
            with(&one(&[&friendly_name, &[0x31, 0x01, 0xff]])),
            der(DerError::Truncated),
            Refused,
        ),
        Case::private(
            "a value cut short",
            with(&one(&[
                &friendly_name,
                &[0x31, 0x04, 0x1e, 0x05, 0x00, 0x6b],
            ])),
            der(DerError::Truncated),
            Refused,
        ),
        Case::private(
            "a NULL after an attribute",
            with(&tlv(0xa0, &[friendly.as_slice(), &[0x05, 0x00]].concat())),
            unexpected(Tag::SEQUENCE, Tag::NULL),
            Refused,
        ),
    ]
}

/// The RFC 8410 curves.
fn curves() -> Vec<Case> {
    let ed = algorithm(&KeyAlgorithm::Ed25519.oid(), &[]);
    let x = algorithm(&KeyAlgorithm::X25519.oid(), &[]);
    let trailing = [tlv(0x04, &ED25519_SEED).as_slice(), &[0x05, 0x00]].concat();
    // The smallest y with no x on the curve, as oxi-ssl's decoder decides.
    let y = (2u8..)
        .map(|y| {
            let mut bytes = [0u8; 32];
            bytes[0] = y;
            bytes
        })
        .find(|bytes| ed25519::VerifyingKey::from_bytes(bytes).is_err())
        .expect("half of all y have no x");
    let mut x25519 = [9u8; 32];
    x25519[31] = 0x40;
    vec![
        Case::private(
            "Ed25519, bytes after the inner OCTET STRING",
            pkcs8(0, &ed, &trailing, &[]),
            der(DerError::TrailingData),
            Read,
        ),
        Case::private(
            "Ed25519 without the inner OCTET STRING",
            pkcs8(0, &ed, &ED25519_SEED, &[]),
            unexpected(Tag::OCTET_STRING, Tag::new(Class::Universal, false, 7)),
            Refused,
        ),
        Case::public(
            "Ed25519 SPKI, not a point",
            spki(&ed, &bits(&y)),
            Err(Error::InvalidPublicKey),
            Read,
        ),
        Case::public(
            "X25519 SPKI, one unused bit",
            spki(&x, &[&[1], &x25519[..]].concat()),
            Err(Error::InvalidPublicKey),
            Read,
        ),
        Case::public(
            "X25519 SPKI, all zero",
            spki(&x, &bits(&[0; 32])),
            Ok(()),
            Read,
        ),
    ]
}

/// EC keys on P-256: the ECPrivateKey (RFC 5915) inside PKCS#8 and the
/// point in an SPKI (RFC 5480).
fn ec() -> Vec<Case> {
    let id_ec = KeyAlgorithm::Ec.oid();
    let p256 = oid(&ObjectIdentifier::from_dotted("1.2.840.10045.3.1.7"));
    let p384 = oid(&ObjectIdentifier::from_dotted("1.3.132.0.34"));
    let secp256k1 = oid(&ObjectIdentifier::from_dotted("1.3.132.0.10"));
    let on_p256 = algorithm(&id_ec, &p256);
    // d starts with a zero octet, so its last 31 octets are the same scalar.
    let mut d = [0x5a; 32];
    d[0] = 0x00;
    d[1] = 0x42;
    let point_of = |d: &[u8]| {
        ec::PrivateKey::from_bytes(Curve::P256, d)
            .expect("0 < d < n")
            .public_key()
            .to_sec1(false)
    };
    let point = point_of(&d);
    let other = point_of(&[0x11; 32]);
    let mut five = [0u8; 32];
    five[31] = 5;
    let five = point_of(&five);
    let compressed = ec::PrivateKey::from_bytes(Curve::P256, &d)
        .expect("0 < d < n")
        .public_key()
        .to_sec1(true);
    let parity = point[64] & 1;
    let mut hybrid = point.clone();
    hybrid[0] = 0x06 | parity;
    let mut wrong_parity = point.clone();
    wrong_parity[0] = 0x06 | (parity ^ 1);
    let mut off_curve = point.clone();
    off_curve[64] ^= 1;
    let mut x_too_big = point.clone();
    x_too_big[1..33].fill(0xff);
    let mut compressed_too_big = compressed.clone();
    compressed_too_big[1..].fill(0xff);
    let n = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").expect("hex");
    let mut n_minus_1 = n.clone();
    n_minus_1[31] -= 1;
    // The generator of secp256k1 (SEC 2 section 2.4.1).
    let k1_generator = hex(concat!(
        "04",
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    ))
    .expect("hex");

    let public = |point: &[u8]| tlv(0xa1, &tlv(0x03, &bits(point)));
    let ec_key = |version: u8, d: &[u8], fields: &[&[u8]]| {
        seq(&[&integer(version), &tlv(0x04, d), &fields.concat()])
    };
    let p8 = |ec_private_key: Vec<u8>| pkcs8(0, &on_p256, &ec_private_key, &[]);
    let with_public = |point: &[u8]| p8(ec_key(1, &d, &[&public(point)]));
    let zero_then = |zeros: usize, d: &[u8]| [vec![0; zeros], d.to_vec()].concat();
    vec![
        Case::private("EC", with_public(&point), Ok(()), Read),
        Case::private("EC, no public key", p8(ec_key(1, &d, &[])), Ok(()), Read),
        Case::private(
            "EC, another key's public key",
            with_public(&other),
            Err(Error::KeyMismatch),
            Read,
        ),
        Case::private(
            "EC, a public key not on the curve",
            with_public(&off_curve),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::private(
            "EC, an empty public key",
            with_public(&[]),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::private(
            "EC, the public key at infinity",
            with_public(&[0]),
            Err(Error::InvalidPublicKey),
            Read,
        ),
        Case::private(
            "EC, a public key with one unused bit",
            p8(ec_key(
                1,
                &d,
                &[&tlv(
                    0xa1,
                    &tlv(0x03, &[&[1], &point[..64], &[point[64] & 0xfe]].concat()),
                )],
            )),
            Err(Error::InvalidPublicKey),
            Read,
        ),
        Case::private(
            "EC, the public key as a primitive [1]",
            p8(ec_key(1, &d, &[&tlv(0x81, &bits(&point))])),
            der(DerError::TrailingData),
            Refused,
        ),
        Case::private(
            "EC, a compressed public key",
            with_public(&compressed),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, a hybrid public key",
            with_public(&hybrid),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, a hybrid public key of the wrong parity",
            with_public(&wrong_parity),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::private(
            "EC, d of 31 octets",
            p8(ec_key(1, &d[1..], &[&public(&point)])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, d of 30 octets and no public key",
            p8(ec_key(1, &d[2..], &[])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, d = 5 in one octet",
            p8(ec_key(1, &[5], &[&public(&five)])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, d of 33 octets with a leading zero",
            p8(ec_key(1, &zero_then(1, &d), &[&public(&point)])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, d of 34 octets with two leading zeros",
            p8(ec_key(1, &zero_then(2, &d), &[&public(&point)])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, d of 33 octets with a leading one",
            p8(ec_key(1, &[&[1], &d[..]].concat(), &[])),
            Err(Error::InvalidPrivateKey),
            Read,
        ),
        Case::private(
            "EC, an empty d",
            p8(ec_key(1, &[], &[])),
            Err(Error::InvalidPrivateKey),
            Read,
        ),
        Case::private(
            "EC, d = 0",
            p8(ec_key(1, &[0; 32], &[])),
            Err(Error::InvalidPrivateKey),
            Read,
        ),
        Case::private(
            "EC, d = n - 1",
            p8(ec_key(1, &n_minus_1, &[])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, d = n",
            p8(ec_key(1, &n, &[])),
            Err(Error::InvalidPrivateKey),
            Read,
        ),
        Case::private(
            "EC, ECPrivateKey version 0",
            p8(ec_key(0, &d, &[&public(&point)])),
            Err(Error::UnsupportedVersion),
            Read,
        ),
        Case::private(
            "EC, ECPrivateKey version 2",
            p8(ec_key(2, &d, &[&public(&point)])),
            Err(Error::UnsupportedVersion),
            Read,
        ),
        Case::private(
            "EC, [0] naming the same curve",
            p8(ec_key(1, &d, &[&tlv(0xa0, &p256), &public(&point)])),
            Ok(()),
            Read,
        ),
        Case::private(
            "EC, [0] naming P-384",
            p8(ec_key(1, &d, &[&tlv(0xa0, &p384), &public(&point)])),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::private(
            "EC, [0] holding NULL",
            p8(ec_key(1, &d, &[&tlv(0xa0, &[0x05, 0x00])])),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::private(
            "EC, [0] holding explicit parameters",
            p8(ec_key(1, &d, &[&tlv(0xa0, &[0x30, 0x00]), &public(&point)])),
            Err(Error::ExplicitParameters),
            Refused,
        ),
        Case::private(
            "EC, [1] before [0]",
            p8(ec_key(1, &d, &[&public(&point), &tlv(0xa0, &p256)])),
            der(DerError::TrailingData),
            Refused,
        ),
        Case::private(
            "EC, bytes after the ECPrivateKey",
            p8([ec_key(1, &d, &[&public(&point)]).as_slice(), &[0x05, 0x00]].concat()),
            der(DerError::TrailingData),
            Read,
        ),
        Case::private(
            "EC, the ECPrivateKey not in an OCTET STRING",
            seq(&[&integer(0), &on_p256, &ec_key(1, &d, &[&public(&point)])]),
            unexpected(Tag::OCTET_STRING, Tag::SEQUENCE),
            Refused,
        ),
        Case::private(
            "EC, NULL parameters",
            pkcs8(
                0,
                &algorithm(&id_ec, &[0x05, 0x00]),
                &ec_key(1, &d, &[&public(&point)]),
                &[],
            ),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::private(
            "EC, no parameters and [0] naming the curve",
            pkcs8(
                0,
                &algorithm(&id_ec, &[]),
                &ec_key(1, &d, &[&tlv(0xa0, &p256), &public(&point)]),
                &[],
            ),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::private(
            "EC, a P-256 key under P-384 parameters",
            pkcs8(
                0,
                &algorithm(&id_ec, &p384),
                &ec_key(1, &d, &[&public(&point)]),
                &[],
            ),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public("EC SPKI", spki(&on_p256, &bits(&point)), Ok(()), Read),
        Case::public(
            "EC SPKI, compressed",
            spki(&on_p256, &bits(&compressed)),
            Ok(()),
            Read,
        ),
        Case::public(
            "EC SPKI, hybrid",
            spki(&on_p256, &bits(&hybrid)),
            Ok(()),
            Read,
        ),
        Case::public(
            "EC SPKI, hybrid of the wrong parity",
            spki(&on_p256, &bits(&wrong_parity)),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, not on the curve",
            spki(&on_p256, &bits(&off_curve)),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, one octet short",
            spki(&on_p256, &bits(&point[..64])),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, one octet long",
            spki(&on_p256, &bits(&[point.as_slice(), &[0]].concat())),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, empty",
            spki(&on_p256, &bits(&[])),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, the point at infinity",
            spki(&on_p256, &bits(&[0])),
            Err(Error::InvalidPublicKey),
            Read,
        ),
        Case::public(
            "EC SPKI, x of all ones",
            spki(&on_p256, &bits(&x_too_big)),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, compressed x of all ones",
            spki(&on_p256, &bits(&compressed_too_big)),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::public(
            "EC SPKI, no parameters",
            spki(&algorithm(&id_ec, &[]), &bits(&point)),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::public(
            "EC SPKI, NULL parameters",
            spki(&algorithm(&id_ec, &[0x05, 0x00]), &bits(&point)),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::public(
            "EC SPKI, the generator of secp256k1",
            spki(&algorithm(&id_ec, &secp256k1), &bits(&k1_generator)),
            Err(Error::UnsupportedCurve),
            Read,
        ),
    ]
}

/// An ML-KEM-512 key in the `priv-only` form whose ŝ was changed so that
/// one ciphertext still decrypts. The opus review of the PKCS#8 layer made
/// it (pct-craft.py): for the ciphertext that the key from the seed 09…09
/// gives for the message 5a…5a, it sets δ̂₀ = û₁ and δ̂₁ = −û₀ on NTT pair 5
/// of ŝ, so that δ̂ᵀ∘û = 0 for that ciphertext and no other. The key
/// passes a pairwise test with that message, and then decapsulates honest
/// ciphertexts to the wrong secret.
fn crafted_ml_kem_key() -> Vec<u8> {
    const CHANGES: [(usize, u8); 6] = [
        (15, 0x8a),
        (16, 0xa2),
        (17, 0x61),
        (399, 0xce),
        (400, 0x29),
        (401, 0xb6),
    ];
    let set = ml_kem::ParameterSet::MlKem512;
    let key = ml_kem::DecapsulationKey::from_seed(set, &[9; 64]);
    let mut options = EncodeOptions::default();
    options.output_formats = vec![MlKeyFormat::PrivOnly];
    let mut der = PrivateKey::from(key)
        .to_der_with(&options)
        .expect("priv-only needs no seed")
        .to_vec();
    let dk = der.len() - set.decapsulation_key_len();
    for (offset, value) in CHANGES {
        der[dk + offset] = value;
    }
    der
}

/// ML-KEM, ML-DSA and SLH-DSA keys.
fn post_quantum() -> Vec<Case> {
    let mut cases = Vec::new();

    // ML-KEM-512 seed-priv: 30 bytes of PKCS#8 and SEQUENCE headers, the
    // 64-byte seed d ‖ z, 4 bytes of OCTET STRING header, then dk ending in z.
    let kem = fixture("ML-KEM-512/priv.der");
    let mut bad_z = kem.clone();
    *bad_z.last_mut().expect("not empty") ^= 1;
    cases.push(
        Case::private(
            "ML-KEM seed-priv, z differs, prefer_seed=no",
            bad_z,
            Err(Error::KeyMismatch),
            Refused,
        )
        .without_prefer_seed(),
    );
    let mut bad_d = kem;
    bad_d[30] ^= 1;
    cases.push(
        Case::private(
            "ML-KEM seed-priv, d differs, prefer_seed=no",
            bad_d.clone(),
            Ok(()),
            Read,
        )
        .without_prefer_seed(),
    );
    cases.push(Case::private(
        "ML-KEM seed-priv, d differs",
        bad_d,
        Err(Error::KeyMismatch),
        Refused,
    ));
    let mismatch = vectors_dir().join("oracle/4.1.1/errors/input-seed-mismatch.der");
    let mismatch =
        fs::read(&mismatch).unwrap_or_else(|err| panic!("{}: {err}", mismatch.display()));
    cases.push(
        Case::private(
            "ML-DSA seed-priv, seed differs, prefer_seed=no",
            mismatch,
            Ok(()),
            Read,
        )
        .without_prefer_seed(),
    );
    let mut bad_pair = fixture("ML-DSA-44/priv-oqskeypair.der");
    *bad_pair.last_mut().expect("not empty") ^= 1;
    cases.push(Case::private(
        "ML-DSA oqskeypair, public half differs",
        bad_pair,
        Ok(()),
        Read,
    ));
    let mut kem_z = fixture("ML-KEM-512/priv-priv-only.der");
    *kem_z.last_mut().expect("not empty") ^= 1;
    cases.push(Case::private(
        "ML-KEM priv-only, z differs",
        kem_z,
        Ok(()),
        Read,
    ));
    // priv-only: 24 bytes of PKCS#8 header and 4 of OCTET STRING header,
    // then ŝ. Both sides' import pairwise test catches a changed ŝ.
    let mut s_hat = fixture("ML-KEM-512/priv-priv-only.der");
    s_hat[24 + 4 + 100] ^= 1;
    cases.push(Case::private(
        "ML-KEM priv-only, ŝ differs",
        s_hat,
        Err(Error::KeyMismatch),
        Refused,
    ));
    cases.push(Case::private(
        "ML-KEM priv-only, ŝ crafted against a fixed pairwise message",
        crafted_ml_kem_key(),
        Err(Error::KeyMismatch),
        Refused,
    ));
    let mut root = fixture("SLH-DSA-SHA2-128s/priv.der");
    *root.last_mut().expect("not empty") ^= 1;
    cases.push(Case::private(
        "SLH-DSA PK.root differs",
        root,
        Err(Error::KeyMismatch),
        Read,
    ));

    let set = ml_kem::ParameterSet::MlKem512;
    let ml_kem_512 = KeyAlgorithm::MlKem(set).oid();
    let kem = algorithm(&ml_kem_512, &[]);
    let dsa = algorithm(
        &KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44).oid(),
        &[],
    );
    let key = ml_kem::DecapsulationKey::from_seed(set, &[3; 64]);
    let ek = key.encapsulation_key().as_bytes();
    let pair = [key.to_expanded().as_slice(), ek].concat();
    let mut unreduced = ek.to_vec();
    unreduced[0] = 0xff;
    unreduced[1] |= 0x0f;
    // 64 and 32 bytes that also parse as `[0] IMPLICIT OCTET STRING` of 62
    // and 30 bytes, a seed-only key of the wrong length.
    let kem_seed: Vec<u8> = [0x80, 0x3e].into_iter().chain(0..62).collect();
    let dsa_seed: Vec<u8> = [0x80, 0x1e].into_iter().chain(0..30).collect();
    cases.extend([
        Case::public(
            "ML-KEM-512 SPKI, NULL parameters",
            spki(&algorithm(&ml_kem_512, &[0x05, 0x00]), &bits(ek)),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::public(
            "ML-KEM-512 SPKI, a coefficient of t̂ at or above q",
            spki(&kem, &bits(&unreduced)),
            Err(Error::InvalidPublicKey),
            Refused,
        ),
        Case::private(
            "ML-KEM-512 bare-seed that starts like a seed-only",
            pkcs8(0, &kem, &kem_seed, &[]),
            Ok(()),
            Read,
        ),
        Case::private(
            "ML-DSA-44 bare-seed that starts like a seed-only",
            pkcs8(0, &dsa, &dsa_seed, &[]),
            Ok(()),
            Read,
        ),
        Case::private(
            "ML-KEM-512 seed-only of 65 bytes",
            pkcs8(0, &kem, &tlv(0x80, &[1; 65]), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
        Case::private(
            "ML-KEM-512 oqskeypair one byte long",
            pkcs8(0, &kem, &tlv(0x04, &[pair.as_slice(), &[0]].concat()), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
        Case::private(
            "ML-KEM-512 oqskeypair one byte short",
            pkcs8(0, &kem, &tlv(0x04, &pair[..pair.len() - 1]), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
    ]);
    cases
}

/// `contents` under the identifier octet `tag` with an indefinite length,
/// closed by the end-of-contents octets (X.690 8.1.3.6).
fn indefinite(tag: u8, contents: &[u8]) -> Vec<u8> {
    [&[tag, 0x80], contents, &[0, 0]].concat()
}

/// `contents` under the identifier octet `tag` with a length in the long
/// form, `octets` octets long, which BER allows and DER does not (X.690
/// 8.1.3.5 and 10.1).
fn long_length(tag: u8, octets: usize, contents: &[u8]) -> Vec<u8> {
    let len = contents.len().to_be_bytes();
    let mut ber = vec![tag, 0x80 | octets as u8];
    ber.extend_from_slice(&len[len.len() - octets..]);
    ber.extend_from_slice(contents);
    ber
}

/// BER key files, which RFC 5958 section 2 asks a reader of
/// OneAsymmetricKey to accept, around the Ed25519 key of `containers`.
fn ber() -> Vec<Case> {
    let ed = algorithm(&KeyAlgorithm::Ed25519.oid(), &[]);
    let key = tlv(0x04, &ED25519_SEED);
    let public = bits(
        ed25519::SigningKey::from_seed(&ED25519_SEED)
            .verifying_key()
            .as_bytes(),
    );
    let v1 = [integer(0), ed.clone(), tlv(0x04, &key)].concat();
    let friendly_name = oid(&ObjectIdentifier::from_dotted("1.2.840.113549.1.9.20"));
    let friendly = seq(&[&friendly_name, &tlv(0x31, &tlv(0x1e, &[0, b'k']))]);
    let constructed_name = tlv(0x31, &tlv(0x3e, &tlv(0x04, &[0, b'k'])));
    let spki_contents = [ed.clone(), tlv(0x03, &public)].concat();
    let segmented_public = [
        tlv(0x03, &public[..11]),
        tlv(0x03, &[&[0], &public[11..]].concat()),
    ]
    .concat();
    let mut padded = public.clone();
    padded[0] = 1;
    padded[32] |= 1;
    vec![
        Case::private(
            "BER: the PrivateKeyInfo length in two octets (c18)",
            long_length(0x30, 1, &v1),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: the PrivateKeyInfo length in four octets",
            long_length(0x30, 4, &v1),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: the PrivateKeyInfo length indefinite (c19)",
            indefinite(0x30, &v1),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: the AlgorithmIdentifier length indefinite",
            seq(&[
                &integer(0),
                &indefinite(0x30, &oid(&KeyAlgorithm::Ed25519.oid())),
                &tlv(0x04, &key),
            ]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: privateKey as a constructed OCTET STRING (c17)",
            seq(&[&integer(0), &ed, &tlv(0x24, &tlv(0x04, &key))]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: privateKey in two segments",
            seq(&[
                &integer(0),
                &ed,
                &tlv(0x24, &[tlv(0x04, &key[..5]), tlv(0x04, &key[5..])].concat()),
            ]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: privateKey in nested segments of indefinite length",
            seq(&[
                &integer(0),
                &ed,
                &indefinite(
                    0x24,
                    &[
                        indefinite(0x24, &tlv(0x04, &key[..5])),
                        tlv(0x04, &key[5..]),
                    ]
                    .concat(),
                ),
            ]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: attributes with an indefinite length",
            seq(&[&v1, &indefinite(0xa0, &friendly)]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: an attribute value as a constructed BMPString",
            seq(&[&v1, &tlv(0xa0, &seq(&[&friendly_name, &constructed_name]))]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: the public key as an indefinite [1] in two segments",
            pkcs8(1, &ed, &key, &[&indefinite(0xa1, &segmented_public)]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER: the public key with its unused bit set",
            pkcs8(1, &ed, &key, &[&tlv(0x81, &padded)]),
            Ok(()),
            Read,
        ),
        Case::private(
            "BER inside privateKey: the CurvePrivateKey length in two octets",
            pkcs8(0, &ed, &long_length(0x04, 1, &ED25519_SEED), &[]),
            der(DerError::NonMinimalLength),
            Read,
        ),
        Case::private(
            "BER inside privateKey: the CurvePrivateKey as a constructed OCTET STRING",
            pkcs8(0, &ed, &tlv(0x24, &key), &[]),
            der(DerError::InvalidTag),
            Read,
        ),
        Case::public(
            "BER: the SPKI length in two octets (c25)",
            long_length(0x30, 1, &spki_contents),
            Ok(()),
            Read,
        ),
        Case::public(
            "BER: the SPKI length indefinite",
            indefinite(0x30, &spki_contents),
            Ok(()),
            Read,
        ),
        Case::public(
            "BER: the SPKI AlgorithmIdentifier length in two octets",
            seq(&[
                &long_length(0x30, 1, &oid(&KeyAlgorithm::Ed25519.oid())),
                &tlv(0x03, &public),
            ]),
            Ok(()),
            Read,
        ),
        Case::public(
            "BER: the SPKI BIT STRING as a constructed BIT STRING (c24)",
            seq(&[&ed, &tlv(0x23, &tlv(0x03, &public))]),
            Ok(()),
            Read,
        ),
        Case::public(
            "BER: the SPKI BIT STRING in two segments",
            seq(&[&ed, &indefinite(0x23, &segmented_public)]),
            Ok(()),
            Refused,
        ),
        Case::public(
            "BER: the SPKI BIT STRING in two segments of definite length",
            seq(&[&ed, &tlv(0x23, &segmented_public)]),
            Ok(()),
            Refused,
        ),
        Case::public(
            "BER: the SPKI BIT STRING after an empty segment",
            seq(&[
                &ed,
                &tlv(0x23, &[tlv(0x03, &[0]), tlv(0x03, &public)].concat()),
            ]),
            Ok(()),
            Refused,
        ),
        Case::public(
            "BER: the SPKI BIT STRING with unused bits in a segment before the last",
            seq(&[
                &ed,
                &tlv(
                    0x23,
                    &[
                        tlv(0x03, &[&[1], &public[1..11]].concat()),
                        tlv(0x03, &[&[0], &public[11..]].concat()),
                    ]
                    .concat(),
                ),
            ]),
            der(DerError::InvalidBitString),
            Refused,
        ),
    ]
}

/// The passphrase of the encrypted edge cases.
const PASSPHRASE: &str = "edge passphrase";

/// An EncryptedPrivateKeyInfo around `ciphertext` with the
/// encryptionAlgorithm DER `algorithm`.
fn encrypted_info(algorithm: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    seq(&[algorithm, &tlv(0x04, ciphertext)])
}

/// A PBES2 identifier: PBKDF2 with `kdf_fields` (the contents of
/// PBKDF2-params), and the scheme `cipher` with `iv`.
fn pbes2(kdf_fields: &[&[u8]], cipher: &ObjectIdentifier, iv: &[u8]) -> Vec<u8> {
    let pbkdf2 = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.12");
    let kdf = seq(&[&oid(&pbkdf2), &seq(kdf_fields)]);
    let scheme = seq(&[&oid(cipher), &tlv(0x04, iv)]);
    algorithm(
        &ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13"),
        &seq(&[&kdf, &scheme]),
    )
}

/// `prf` with NULL parameters.
fn prf_identifier(prf: Pbkdf2Prf) -> Vec<u8> {
    algorithm(&prf.oid(), &[0x05, 0x00])
}

/// The ciphertext of `plaintext` under [`PASSPHRASE`], or `passphrase`,
/// with `parameters`, as oxi-ssl's encryption gives it (the fixtures check
/// it against both oracles byte for byte).
fn ciphertext(plaintext: &[u8], passphrase: &str, parameters: &Pbes2Parameters) -> Vec<u8> {
    let der = EncryptedPrivateKeyInfo::encrypt(plaintext, passphrase.as_bytes(), parameters)
        .expect("encrypts");
    EncryptedPrivateKeyInfo::from_der(&der)
        .expect("parses")
        .encrypted_data
        .to_vec()
}

/// Encrypted PKCS#8 around the Ed25519 key of `containers`: the PBES2
/// parameters, the ciphertext, the scheme, and BER.
fn encrypted() -> Vec<Case> {
    let ed = algorithm(&KeyAlgorithm::Ed25519.oid(), &[]);
    let plain = pkcs8(0, &ed, &tlv(0x04, &ED25519_SEED), &[]);
    let salt = [3u8; 16];
    let iv = [4u8; 16];
    let aes256 = Pbes2Cipher::Aes256Cbc.oid();
    let scheme =
        |cipher: Pbes2Cipher, prf: Pbkdf2Prf, salt: &[u8], iterations: u32| Pbes2Parameters {
            salt: salt.to_vec(),
            iterations: NonZeroU32::new(iterations).expect("nonzero"),
            prf,
            cipher,
            iv: iv.to_vec(),
        };
    let parameters = |prf: Pbkdf2Prf, salt: &[u8]| scheme(Pbes2Cipher::Aes256Cbc, prf, salt, 2048);
    let sha256 = parameters(Pbkdf2Prf::HMAC_SHA256, &salt);
    let sha1 = parameters(Pbkdf2Prf::HMAC_SHA1, &salt);
    let body = ciphertext(&plain, PASSPHRASE, &sha256);
    let body_sha1 = ciphertext(&plain, PASSPHRASE, &sha1);
    let salt_der = tlv(0x04, &salt);
    let iterations = tlv(0x02, &[0x08, 0x00]);
    let prf256 = prf_identifier(Pbkdf2Prf::HMAC_SHA256);
    let usual = pbes2(&[&salt_der, &iterations, &prf256], &aes256, &iv);
    let with = |kdf_fields: &[&[u8]]| encrypted_info(&pbes2(kdf_fields, &aes256, &iv), &body);
    let ber_plain = indefinite(
        0x30,
        &[integer(0), ed.clone(), tlv(0x04, &tlv(0x04, &ED25519_SEED))].concat(),
    );
    let empty_salt = parameters(Pbkdf2Prf::HMAC_SHA256, &[]);
    let pbes1 = algorithm(
        &ObjectIdentifier::from_dotted("1.2.840.113549.1.5.3"),
        &seq(&[&tlv(0x04, &[5; 8]), &tlv(0x02, &[0x08, 0x00])]),
    );
    let encrypted =
        |name, der, oxi, oracle| Case::of(Form::Encrypted(PASSPHRASE), name, der, oxi, oracle);
    let count = |iterations: u64| with(&[&salt_der, &uint(iterations), &prf256]);
    // The key under AES-128 or AES-192 with keyLength `key_len` written out.
    let key_length = |cipher: Pbes2Cipher, key_len: u8| {
        let body = ciphertext(
            &plain,
            PASSPHRASE,
            &scheme(cipher, Pbkdf2Prf::HMAC_SHA256, &salt, 2048),
        );
        let kdf_fields: [&[u8]; 4] = [&salt_der, &iterations, &integer(key_len), &prf256];
        encrypted_info(&pbes2(&kdf_fields, &cipher.oid(), &iv), &body)
    };
    let many = scheme(
        Pbes2Cipher::Aes256Cbc,
        Pbkdf2Prf::HMAC_SHA256,
        &salt,
        70_000,
    );
    // An Ed25519 key of 48 bytes, three blocks, whose last byte, 0x2a, is no
    // padding: its ciphertext without the padding block.
    let unpadded = pkcs8(0, &ed, &tlv(0x04, &[0x2a; 32]), &[]);
    let unpadded_body = ciphertext(&unpadded, PASSPHRASE, &sha256);
    vec![
        encrypted(
            "PBES2, as OpenSSL writes it",
            encrypted_info(&usual, &body),
            Ok(()),
            Read,
        ),
        Case::of(
            Form::Encrypted("edge passphrasf"),
            "PBES2, a wrong passphrase",
            encrypted_info(&usual, &body),
            Err(Error::DecryptionFailed),
            Refused,
        ),
        Case::of(
            Form::Encrypted(""),
            "PBES2, the empty passphrase",
            encrypted_info(&usual, &ciphertext(&plain, "", &sha256)),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, keyLength 32 written out",
            with(&[&salt_der, &iterations, &integer(32), &prf256]),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, keyLength 16 under AES-256",
            with(&[&salt_der, &iterations, &integer(16), &prf256]),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, hmacWithSHA1 left out",
            encrypted_info(&pbes2(&[&salt_der, &iterations], &aes256, &iv), &body_sha1),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, hmacWithSHA1 written out",
            encrypted_info(
                &pbes2(
                    &[
                        &salt_der,
                        &iterations,
                        &prf_identifier(Pbkdf2Prf::HMAC_SHA1),
                    ],
                    &aes256,
                    &iv,
                ),
                &body_sha1,
            ),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, the PRF without NULL",
            with(&[
                &salt_der,
                &iterations,
                &algorithm(&Pbkdf2Prf::HMAC_SHA256.oid(), &[]),
            ]),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, the PRF with an OCTET STRING as parameters",
            with(&[
                &salt_der,
                &iterations,
                &algorithm(&Pbkdf2Prf::HMAC_SHA256.oid(), &[0x04, 0x00]),
            ]),
            Err(Error::InvalidParameters),
            Read,
        ),
        encrypted(
            "PBES2, an unknown PRF",
            with(&[
                &salt_der,
                &iterations,
                &algorithm(
                    &ObjectIdentifier::from_dotted("1.2.840.113549.2.99"),
                    &[0x05, 0x00],
                ),
            ]),
            Err(Error::UnsupportedEncryption),
            Refused,
        ),
        encrypted(
            "PBES2, iteration count 0",
            with(&[&salt_der, &integer(0), &prf256]),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, iteration count 2^31",
            count(1 << 31),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, iteration count 2^32 - 1",
            count(u64::from(u32::MAX)),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, iteration count 2^32 + 2048",
            count((1 << 32) + 2048),
            Err(Error::InvalidParameters),
            Read,
        ),
        encrypted(
            "PBES2, 70,000 iterations",
            encrypted_info(
                &pbes2(&[&salt_der, &uint(70_000), &prf256], &aes256, &iv),
                &ciphertext(&plain, PASSPHRASE, &many),
            ),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, keyLength 16 under AES-128",
            key_length(Pbes2Cipher::Aes128Cbc, 16),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, keyLength 32 under AES-128",
            key_length(Pbes2Cipher::Aes128Cbc, 32),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, keyLength 24 under AES-192",
            key_length(Pbes2Cipher::Aes192Cbc, 24),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, keyLength 16 under AES-192",
            key_length(Pbes2Cipher::Aes192Cbc, 16),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, an IV of 15 bytes",
            encrypted_info(
                &pbes2(&[&salt_der, &iterations, &prf256], &aes256, &iv[..15]),
                &body,
            ),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, the salt from another source",
            with(&[
                &algorithm(&KeyAlgorithm::Ed25519.oid(), &[]),
                &iterations,
                &prf256,
            ]),
            Err(Error::UnsupportedEncryption),
            Refused,
        ),
        encrypted(
            "PBES2, an empty salt",
            encrypted_info(
                &pbes2(&[&tlv(0x04, &[]), &iterations, &prf256], &aes256, &iv),
                &ciphertext(&plain, PASSPHRASE, &empty_salt),
            ),
            Ok(()),
            Read,
        ),
        encrypted(
            "PBES2, no parameters",
            encrypted_info(
                &algorithm(&ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13"), &[]),
                &body,
            ),
            Err(Error::InvalidParameters),
            Refused,
        ),
        encrypted(
            "PBES2, an unknown key derivation function",
            encrypted_info(
                &algorithm(
                    &ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13"),
                    &seq(&[
                        &algorithm(
                            &ObjectIdentifier::from_dotted("1.3.6.1.4.1.11591.4.99"),
                            &[],
                        ),
                        &seq(&[&oid(&aes256), &tlv(0x04, &iv)]),
                    ]),
                ),
                &body,
            ),
            Err(Error::UnsupportedEncryption),
            Refused,
        ),
        encrypted(
            "PBES1, pbeWithMD5AndDES-CBC",
            encrypted_info(&pbes1, &body[..16]),
            Err(Error::UnsupportedEncryption),
            Refused,
        ),
        encrypted(
            "PBES2, the ciphertext one byte short",
            encrypted_info(&usual, &body[..body.len() - 1]),
            Err(Error::DecryptionFailed),
            Refused,
        ),
        encrypted(
            "PBES2, an empty ciphertext",
            encrypted_info(&usual, &[]),
            Err(Error::DecryptionFailed),
            Refused,
        ),
        encrypted(
            "PBES2, a PrivateKeyInfo encrypted without padding",
            encrypted_info(&usual, &unpadded_body[..48]),
            Err(Error::DecryptionFailed),
            Refused,
        ),
        encrypted(
            "PBES2, decrypting to an empty SEQUENCE",
            encrypted_info(&usual, &ciphertext(&[0x30, 0x00], PASSPHRASE, &sha256)),
            Err(Error::DecryptionFailed),
            Refused,
        ),
        encrypted(
            "PBES2, decrypting to a PrivateKeyInfo with bytes after it",
            encrypted_info(
                &usual,
                &ciphertext(&[plain.as_slice(), &[0, 0]].concat(), PASSPHRASE, &sha256),
            ),
            Err(Error::DecryptionFailed),
            Read,
        ),
        encrypted(
            "two zero bytes after the EncryptedPrivateKeyInfo",
            [encrypted_info(&usual, &body).as_slice(), &[0, 0]].concat(),
            der(DerError::TrailingData),
            Read,
        ),
        encrypted(
            "BER: the EncryptedPrivateKeyInfo length indefinite",
            indefinite(0x30, &[usual.as_slice(), &tlv(0x04, &body)].concat()),
            Ok(()),
            Read,
        ),
        encrypted(
            "BER: encryptedData in two segments",
            seq(&[
                &usual,
                &tlv(
                    0x24,
                    &[tlv(0x04, &body[..16]), tlv(0x04, &body[16..])].concat(),
                ),
            ]),
            Ok(()),
            Read,
        ),
        encrypted(
            "BER: the PrivateKeyInfo inside with an indefinite length",
            encrypted_info(&usual, &ciphertext(&ber_plain, PASSPHRASE, &sha256)),
            Ok(()),
            Read,
        ),
    ]
}

/// A P-256 ECPrivateKey with `version`, the scalar `d`, and the `[0]` and
/// `[1]` fields when given.
fn ec_private_key(
    version: u8,
    d: &[u8],
    parameters: Option<&[u8]>,
    point: Option<&[u8]>,
) -> Vec<u8> {
    let parameters = parameters.map(|p| tlv(0xa0, p)).unwrap_or_default();
    let point = point
        .map(|p| tlv(0xa1, &tlv(0x03, &bits(p))))
        .unwrap_or_default();
    seq(&[&integer(version), &tlv(0x04, d), &parameters, &point])
}

/// Bare SEC1 ECPrivateKeys on P-256 (RFC 5915).
fn sec1() -> Vec<Case> {
    let p256 = oid(&ObjectIdentifier::from_dotted("1.2.840.10045.3.1.7"));
    let secp256k1 = oid(&ObjectIdentifier::from_dotted("1.3.132.0.10"));
    let d = [0x33; 32];
    let point_of = |d: &[u8]| {
        ec::PrivateKey::from_bytes(Curve::P256, d)
            .expect("0 < d < n")
            .public_key()
            .to_sec1(false)
    };
    let point = point_of(&d);
    let other = point_of(&[0x11; 32]);
    let usual = ec_private_key(1, &d, Some(&p256), Some(&point));
    let sec1 = |name, der, oxi, oracle| Case::of(Form::Sec1, name, der, oxi, oracle);
    vec![
        sec1("SEC1, as OpenSSL writes it", usual.clone(), Ok(()), Read),
        sec1(
            "SEC1 without its public key",
            ec_private_key(1, &d, Some(&p256), None),
            Ok(()),
            Read,
        ),
        sec1(
            "SEC1 without parameters",
            ec_private_key(1, &d, None, Some(&point)),
            Err(Error::InvalidParameters),
            Refused,
        ),
        sec1(
            "SEC1 with NULL parameters",
            ec_private_key(1, &d, Some(&[0x05, 0x00]), Some(&point)),
            Err(Error::InvalidParameters),
            Refused,
        ),
        sec1(
            "SEC1 on secp256k1",
            ec_private_key(1, &d, Some(&secp256k1), None),
            Err(Error::UnsupportedCurve),
            Read,
        ),
        sec1(
            "SEC1 version 0",
            ec_private_key(0, &d, Some(&p256), Some(&point)),
            Err(Error::UnsupportedVersion),
            Read,
        ),
        sec1(
            "SEC1 with another key's point",
            ec_private_key(1, &d, Some(&p256), Some(&other)),
            Err(Error::KeyMismatch),
            Read,
        ),
        sec1(
            "SEC1 with d = 0",
            ec_private_key(1, &[0; 32], Some(&p256), None),
            Err(Error::InvalidPrivateKey),
            Read,
        ),
        sec1(
            "two zero bytes after the SEC1 key",
            [usual.as_slice(), &[0, 0]].concat(),
            der(DerError::TrailingData),
            Read,
        ),
        sec1(
            "BER: SEC1 with an indefinite length",
            indefinite(0x30, &usual[2..]),
            Ok(()),
            Read,
        ),
    ]
}

/// The nine INTEGERs of the RSA-2048 PKCS#1 fixture of 4.1.1, in order:
/// version, n, e, d, p, q, dP, dQ, qInv.
fn rsa_parts() -> Vec<Vec<u8>> {
    let der = fixture("RSA-2048/priv-pkcs1.der");
    let mut outer = Reader::new(&der);
    let mut fields = outer.read_sequence().expect("an RSAPrivateKey");
    (0..9)
        .map(|_| {
            fields
                .read::<Integer>()
                .expect("an INTEGER")
                .as_bytes()
                .to_vec()
        })
        .collect()
}

/// An RSAPrivateKey of `parts`, with `other_primes` after them.
fn rsa_private_key(parts: &[Vec<u8>], other_primes: &[u8]) -> Vec<u8> {
    let integers: Vec<Vec<u8>> = parts.iter().map(|part| tlv(0x02, part)).collect();
    tlv(0x30, &[integers.concat().as_slice(), other_primes].concat())
}

/// `parts` with the part at `index` replaced by `value`.
fn with_part(parts: &[Vec<u8>], index: usize, value: Vec<u8>) -> Vec<Vec<u8>> {
    let mut parts = parts.to_vec();
    parts[index] = value;
    parts
}

/// The 64 KB primes of the first review's crafted RSA key: 65,536 octets of
/// 0xc3, odd, and the same with 0x77 second.
fn primes_of_64_kb() -> (Vec<u8>, Vec<u8>) {
    let mut p = vec![0xc3; 1 << 16];
    p[(1 << 16) - 1] |= 1;
    let mut q = p.clone();
    q[1] = 0x77;
    // An INTEGER's sign octet, since the first octet has its top bit set.
    ([&[0], p.as_slice()].concat(), [&[0], q.as_slice()].concat())
}

/// 2^800000 + 1, the prime of the second review's crafted RSA key.
fn prime_of_800_000_bits() -> Vec<u8> {
    let mut p = vec![0; 100_001];
    p[0] = 1;
    p[100_000] = 1;
    p
}

/// `bytes` with `mask` XORed into the last octet.
fn last_octet_xor(bytes: &[u8], mask: u8) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last ^= mask;
    }
    bytes
}

/// RSA and RSA-PSS keys: PKCS#1 RSAPrivateKey and RSAPublicKey, and the
/// `rsaEncryption` and `id-RSASSA-PSS` identifiers in PKCS#8 and SPKI.
fn rsa() -> Vec<Case> {
    let parts = rsa_parts();
    let private = rsa_private_key(&parts, &[]);
    let public = seq(&[&tlv(0x02, &parts[1]), &tlv(0x02, &parts[2])]);
    let rsa_oid = KeyAlgorithm::Rsa.oid();
    let pss_oid = KeyAlgorithm::RsaPss.oid();
    let rsa_null = algorithm(&rsa_oid, &[0x05, 0x00]);
    let other_prime = seq(&[&seq(&[&integer(3), &integer(1), &integer(1)])]);
    let even_n = last_octet_xor(&parts[1], 1);
    let negative_n = parts[1][1..].to_vec();
    let longer_than_n = [&[1], parts[1].as_slice()].concat();
    let (p_64k, q_64k) = primes_of_64_kb();
    let pkcs1 = |name, der, oxi, oracle| Case::of(Form::Pkcs1, name, der, oxi, oracle);
    let pkcs1_public = |name, der, oxi, oracle| Case::of(Form::Pkcs1Public, name, der, oxi, oracle);
    let problem = |problem| Err(Error::Rsa(rsa::Error::InvalidPrivateKey(problem)));
    let sha256 = seq(&[
        &oid(&ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.1")),
        &[0x05, 0x00],
    ]);
    let sha256_bare = seq(&[&oid(&ObjectIdentifier::from_dotted(
        "2.16.840.1.101.3.4.2.1",
    ))]);
    let sha256_octets = seq(&[
        &oid(&ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.1")),
        &[0x04, 0x00],
    ]);
    let sha3_256 = seq(&[
        &oid(&ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.8")),
        &[0x05, 0x00],
    ]);
    let shake128 = seq(&[&oid(&ObjectIdentifier::from_dotted(
        "2.16.840.1.101.3.4.2.11",
    ))]);
    let mgf1 = |hash: &[u8]| {
        tlv(
            0xa1,
            &seq(&[
                &oid(&ObjectIdentifier::from_dotted("1.2.840.113549.1.1.8")),
                hash,
            ]),
        )
    };
    let pss = |fields: &[&[u8]]| spki(&algorithm(&pss_oid, &seq(fields)), &bits(&public));
    let full = [tlv(0xa0, &sha256), mgf1(&sha256), tlv(0xa2, &integer(32))];
    vec![
        pkcs1(
            "PKCS#1, as OpenSSL writes it",
            private.clone(),
            Ok(()),
            Read,
        ),
        pkcs1(
            "PKCS#1 version 1 without otherPrimeInfos",
            rsa_private_key(&with_part(&parts, 0, vec![1]), &[]),
            Err(Error::UnsupportedVersion),
            Refused,
        ),
        pkcs1(
            "PKCS#1 version 0 with otherPrimeInfos",
            rsa_private_key(&parts, &other_prime),
            Err(Error::UnsupportedVersion),
            Read,
        ),
        pkcs1(
            "PKCS#1, n is not p q",
            rsa_private_key(&with_part(&parts, 1, last_octet_xor(&parts[1], 2)), &[]),
            Ok(()),
            Read,
        ),
        pkcs1(
            "PKCS#1, d e is not 1",
            rsa_private_key(&with_part(&parts, 3, last_octet_xor(&parts[3], 2)), &[]),
            Ok(()),
            Read,
        ),
        pkcs1(
            "PKCS#1, dP is not d mod (p - 1)",
            rsa_private_key(&with_part(&parts, 6, last_octet_xor(&parts[6], 2)), &[]),
            Ok(()),
            Read,
        ),
        pkcs1(
            "PKCS#1, qInv is not the inverse of q",
            rsa_private_key(&with_part(&parts, 8, last_octet_xor(&parts[8], 1)), &[]),
            Ok(()),
            Read,
        ),
        pkcs1(
            "PKCS#1, e = 1",
            rsa_private_key(&with_part(&parts, 2, vec![1]), &[]),
            problem(rsa::KeyProblem::BadE),
            Read,
        ),
        pkcs1(
            "PKCS#1, e = -1",
            rsa_private_key(&with_part(&parts, 2, vec![0xff]), &[]),
            Err(Error::InvalidPrivateKey),
            ReadBefore41,
        ),
        pkcs1(
            "PKCS#1, p and q as long as n",
            rsa_private_key(
                &with_part(&with_part(&parts, 4, parts[1].clone()), 5, parts[1].clone()),
                &[],
            ),
            Err(Error::InvalidPrivateKey),
            Read,
        ),
        pkcs1(
            "PKCS#1, d an octet longer than n",
            rsa_private_key(&with_part(&parts, 3, longer_than_n.clone()), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
        pkcs1(
            "PKCS#1, qInv an octet longer than n",
            rsa_private_key(&with_part(&parts, 8, longer_than_n.clone()), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
        pkcs1(
            "PKCS#1, p and q of 64 KB",
            rsa_private_key(&with_part(&with_part(&parts, 4, p_64k), 5, q_64k), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
        pkcs1(
            "PKCS#1, p = 2^800000 + 1",
            rsa_private_key(&with_part(&parts, 4, prime_of_800_000_bits()), &[]),
            Err(Error::InvalidPrivateKey),
            Refused,
        ),
        pkcs1(
            "two zero bytes after the PKCS#1 key",
            [private.as_slice(), &[0, 0]].concat(),
            der(DerError::TrailingData),
            Read,
        ),
        pkcs1(
            "BER: PKCS#1 with an indefinite length",
            indefinite(0x30, &private[4..]),
            Ok(()),
            Read,
        ),
        pkcs1_public(
            "RSAPublicKey, as OpenSSL writes it",
            public.clone(),
            Ok(()),
            Read,
        ),
        pkcs1_public(
            "RSAPublicKey, an even modulus",
            seq(&[&tlv(0x02, &even_n), &tlv(0x02, &parts[2])]),
            Err(Error::Rsa(rsa::Error::InvalidModulus)),
            Read,
        ),
        pkcs1_public(
            "RSAPublicKey, a negative modulus",
            seq(&[&tlv(0x02, &negative_n), &tlv(0x02, &parts[2])]),
            Err(Error::InvalidPublicKey),
            ReadBefore41,
        ),
        pkcs1_public(
            "RSAPublicKey, a negative exponent",
            seq(&[&tlv(0x02, &parts[1]), &tlv(0x02, &[0xff])]),
            Err(Error::InvalidPublicKey),
            ReadBefore41,
        ),
        pkcs1_public(
            "BER: RSAPublicKey with an indefinite length",
            indefinite(0x30, &public[4..]),
            Ok(()),
            Read,
        ),
        Case::private(
            "rsaEncryption PKCS#8",
            pkcs8(0, &rsa_null, &private, &[]),
            Ok(()),
            Read,
        ),
        Case::private(
            "rsaEncryption PKCS#8 without parameters",
            pkcs8(0, &algorithm(&rsa_oid, &[]), &private, &[]),
            Err(Error::InvalidParameters),
            Read,
        ),
        Case::public(
            "rsaEncryption SPKI",
            spki(&rsa_null, &bits(&public)),
            Ok(()),
            Read,
        ),
        Case::public(
            "rsaEncryption SPKI without parameters",
            spki(&algorithm(&rsa_oid, &[]), &bits(&public)),
            Err(Error::InvalidParameters),
            Read,
        ),
        Case::public(
            "rsaEncryption SPKI with an empty SEQUENCE as parameters",
            spki(&algorithm(&rsa_oid, &[0x30, 0x00]), &bits(&public)),
            Err(Error::InvalidParameters),
            Read,
        ),
        Case::public(
            "rsaEncryption SPKI, bytes after the RSAPublicKey",
            spki(&rsa_null, &bits(&[public.as_slice(), &[0, 0]].concat())),
            der(DerError::TrailingData),
            Read,
        ),
        Case::public(
            "rsaEncryption SPKI, one unused bit",
            spki(&rsa_null, &[&[1], public.as_slice()].concat()),
            Err(Error::InvalidPublicKey),
            Read,
        ),
        Case::private(
            "RSA-PSS PKCS#8 with parameters",
            pkcs8(
                0,
                &algorithm(&pss_oid, &seq(&full.each_ref().map(Vec::as_slice))),
                &private,
                &[],
            ),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI without parameters",
            spki(&algorithm(&pss_oid, &[]), &bits(&public)),
            Ok(()),
            Read,
        ),
        Case::public("RSA-PSS SPKI, the defaults", pss(&[]), Ok(()), Read),
        Case::public(
            "RSA-PSS SPKI, the three parameters",
            pss(&full.each_ref().map(Vec::as_slice)),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, saltLength 20 written out",
            pss(&[&tlv(0xa2, &integer(20))]),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, trailerField 1 written out",
            pss(&[&tlv(0xa3, &integer(1))]),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, trailerField 2",
            pss(&[&tlv(0xa3, &integer(2))]),
            Err(Error::InvalidParameters),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, SHA-256 without NULL",
            pss(&[&tlv(0xa0, &sha256_bare)]),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, SHA-256 with an OCTET STRING as parameters",
            pss(&[&tlv(0xa0, &sha256_octets)]),
            Err(Error::InvalidParameters),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, SHA3-256",
            pss(&[&tlv(0xa0, &sha3_256), &mgf1(&sha3_256)]),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, SHAKE128",
            pss(&[&tlv(0xa0, &shake128)]),
            Err(Error::InvalidParameters),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, a mask generation function other than MGF1",
            pss(&[&tlv(
                0xa1,
                &seq(&[
                    &oid(&ObjectIdentifier::from_dotted("1.2.840.113549.1.1.99")),
                    &sha256,
                ]),
            )]),
            Err(Error::InvalidParameters),
            Refused,
        ),
        Case::public(
            "RSA-PSS SPKI, NULL parameters",
            spki(&algorithm(&pss_oid, &[0x05, 0x00]), &bits(&public)),
            unexpected(Tag::SEQUENCE, Tag::new(Class::Universal, false, 5)),
            Refused,
        ),
        Case::public(
            "RSA-PSS SPKI, a salt longer than the key",
            pss(&[&tlv(0xa2, &tlv(0x02, &[0x03, 0xe8]))]),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, saltLength 2^31 - 1",
            pss(&[&tlv(0xa2, &uint((1 << 31) - 1))]),
            Ok(()),
            Read,
        ),
        Case::public(
            "RSA-PSS SPKI, saltLength 2^31",
            pss(&[&tlv(0xa2, &uint(1 << 31))]),
            Err(Error::InvalidParameters),
            Read,
        ),
    ]
}

fn cases() -> Vec<Case> {
    [
        containers(),
        attributes(),
        ber(),
        curves(),
        ec(),
        post_quantum(),
        encrypted(),
        sec1(),
        rsa(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn find<'c>(cases: &'c [Case], name: &str) -> &'c [u8] {
    &cases
        .iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("no case {name:?}"))
        .der
}

#[test]
fn edge_cases_read_as_recorded() {
    let cases = cases();
    let mut names: Vec<&str> = cases.iter().map(|case| case.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), cases.len(), "case names are unique");
    let differences: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let read = case.read();
            (read != case.oxi).then(|| format!("{}: {read:?}, recorded {:?}", case.name, case.oxi))
        })
        .collect();
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    eprintln!("{} edge cases read by oxi-ssl as recorded", cases.len());
}

#[test]
fn oracles_read_edge_cases_as_recorded() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let cases = cases();
    let mut differences = Vec::new();
    for oracle in oracles.iter().filter(|oracle| oracle.at_least(3, 5)) {
        let dir = scratch(oracle, "edge_cases", "all");
        for (index, case) in cases.iter().enumerate() {
            let file = format!("case-{index}.der");
            write(&dir.join(&file), &case.der);
            let args = case.oracle_args(&file);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let verdict = if run(oracle, &dir, &args).status.success() {
                Read
            } else {
                Refused
            };
            if verdict != case.oracle.of(oracle) {
                differences.push(format!(
                    "{}: {} (case-{index}.der): {verdict:?}, recorded {:?}",
                    oracle.version, case.name, case.oracle
                ));
            }
        }
        eprintln!("{}: {} edge cases read", oracle.version, cases.len());
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));

    // A key read without its public key is written back without it, by
    // both sides.
    let no_public = find(&cases, "EC, no public key");
    let key = PrivateKey::from_der(no_public).expect("read");
    for oracle in &oracles {
        let dir = scratch(oracle, "edge_cases", "all");
        write(&dir.join("no-public.der"), no_public);
        let pem = stdout(
            oracle,
            &dir,
            &["pkey", "-inform", "DER", "-in", "no-public.der"],
        );
        assert!(pem == key.to_pem().as_bytes(), "{}", oracle.version);
    }
}

/// The crafted files of the two reviews that held the reader for minutes to
/// hours are each refused within [`SLOW_FILE_BOUND`]: RSA keys whose primes
/// outgrow the modulus, as PKCS#1, PKCS#8, and encrypted PKCS#8, and
/// encrypted keys asking for 2^31 - 1, 2^31, or 2^32 - 1 PBKDF2 iterations,
/// read with the default limit.
#[test]
fn crafted_slow_files_are_refused_quickly() {
    let cases = cases();
    let passphrase = PASSPHRASE.as_bytes();
    let rsa_null = algorithm(&KeyAlgorithm::Rsa.oid(), &[0x05, 0x00]);
    let one_iteration = Pbes2Parameters {
        salt: vec![3; 16],
        iterations: NonZeroU32::MIN,
        prf: Pbkdf2Prf::HMAC_SHA256,
        cipher: Pbes2Cipher::Aes256Cbc,
        iv: vec![4; 16],
    };
    let mut files: Vec<(String, Vec<u8>, Error)> = Vec::new();
    for name in ["PKCS#1, p and q of 64 KB", "PKCS#1, p = 2^800000 + 1"] {
        let pkcs1 = find(&cases, name).to_vec();
        let pkcs8 = pkcs8(0, &rsa_null, &pkcs1, &[]);
        let encrypted =
            EncryptedPrivateKeyInfo::encrypt(&pkcs8, passphrase, &one_iteration).expect("encrypts");
        files.push((
            format!("{name}, as PKCS#1"),
            pkcs1,
            Error::InvalidPrivateKey,
        ));
        files.push((
            format!("{name}, as PKCS#8"),
            pkcs8,
            Error::InvalidPrivateKey,
        ));
        // Once decrypted, a key that is refused gives the error a wrong
        // passphrase gives, so that it shows nothing of the plaintext.
        files.push((
            format!("{name}, as encrypted PKCS#8"),
            encrypted,
            Error::DecryptionFailed,
        ));
    }
    let prf256 = prf_identifier(Pbkdf2Prf::HMAC_SHA256);
    let most = pbes2(
        &[&tlv(0x04, &[3; 16]), &uint((1 << 31) - 1), &prf256],
        &Pbes2Cipher::Aes256Cbc.oid(),
        &[4; 16],
    );
    files.push((
        "PBES2, iteration count 2^31 - 1".into(),
        encrypted_info(&most, &[0; 64]),
        Error::TooManyIterations,
    ));
    for name in [
        "PBES2, iteration count 2^31",
        "PBES2, iteration count 2^32 - 1",
    ] {
        files.push((
            name.into(),
            find(&cases, name).to_vec(),
            Error::InvalidParameters,
        ));
    }
    for (name, der, error) in &files {
        let start = Instant::now();
        let read = if name.starts_with("PBES2") || name.ends_with("encrypted PKCS#8") {
            PrivateKey::from_encrypted_der(der, passphrase)
        } else if name.ends_with("PKCS#8") {
            PrivateKey::from_der(der)
        } else {
            PrivateKey::from_pkcs1_der(der)
        };
        let elapsed = start.elapsed();
        assert_eq!(read.map(drop), Err(*error), "{name}");
        assert!(elapsed < SLOW_FILE_BOUND, "{name}: {elapsed:?}");
        eprintln!("{name} ({} bytes): {error:?} in {elapsed:?}", der.len());
    }
    assert_eq!(files.len(), 9);
}

/// How long refusing a crafted slow file may take. Each took 30 seconds or
/// more before the checks that refuse it, and takes milliseconds now.
const SLOW_FILE_BOUND: Duration = Duration::from_secs(1);

#[test]
fn containers_write_back_what_they_read() {
    let cases = cases();
    for name in [
        "v1",
        "v2 with its public key",
        "v2 with attributes and a public key",
        "one friendlyName attribute",
    ] {
        let der = find(&cases, name);
        let info = PrivateKeyInfo::from_der(der).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(*info.to_der(), der, "{name}");
    }
    let v2 = PrivateKeyInfo::from_der(find(&cases, "v2 without a public key")).expect("v2");
    assert_eq!(*v2.to_der(), find(&cases, "v1"), "v2 without a public key");

    let no_public = find(&cases, "EC, no public key");
    let key = PrivateKey::from_der(no_public).expect("read");
    assert_eq!(*key.to_der(), no_public, "EC, no public key");
}

#[test]
fn ber_files_write_back_as_der() {
    let cases = cases();
    let v1 = find(&cases, "v1").to_vec();
    let spki = find(&cases, "SPKI").to_vec();
    let read: Vec<&Case> = cases
        .iter()
        .filter(|case| {
            case.name.starts_with("BER: ")
                && case.oxi.is_ok()
                && matches!(case.form, Form::Pkcs8 | Form::Spki)
        })
        .collect();
    let expected = |case: &Case| if case.form == Form::Spki { &spki } else { &v1 };
    for case in &read {
        let written = if case.form == Form::Spki {
            PublicKey::from_der(&case.der).map(|key| key.to_der())
        } else {
            PrivateKey::from_der(&case.der).map(|key| key.to_der().to_vec())
        };
        assert_eq!(written.as_ref(), Ok(expected(case)), "{}", case.name);
    }
    eprintln!("{} BER key files written back as DER", read.len());

    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let dir = scratch(oracle, "ber", "all");
        for (index, case) in read.iter().filter(|case| case.oracle == Read).enumerate() {
            let file = format!("ber-{index}.der");
            write(&dir.join(&file), &case.der);
            let mut args = vec!["pkey", "-inform", "DER", "-in", &file, "-outform", "DER"];
            if case.form == Form::Spki {
                args.push("-pubin");
            }
            let written = stdout(oracle, &dir, &args);
            assert!(
                written == *expected(case),
                "{}: {}",
                oracle.version,
                case.name
            );
        }
    }
}

/// The SEC1 key files of `scripts/key-fixtures.sh sec1`, and 3.5.10's
/// `genpkey -outform DER` EC keys, which are SEC1 too: each reads back and
/// writes again byte for byte, and gives the key its PKCS#8 file holds.
#[test]
fn sec1_key_files_round_trip_byte_for_byte() {
    let sec1_pem = |path: &Path| {
        let bytes = fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let key = PrivateKey::from_sec1_pem(&bytes)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let written = key.to_sec1_pem().expect("EC");
        assert!(
            written.as_bytes() == bytes,
            "{} does not write back",
            path.display()
        );
        key
    };
    let sec1_der = |path: &Path| {
        let bytes = fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let key = PrivateKey::from_sec1_der(&bytes)
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert!(
            *key.to_sec1_der().expect("EC") == bytes,
            "{} does not write back",
            path.display()
        );
        key
    };
    for version in ["4.1.1", "3.5.10"] {
        let keys = vectors_dir().join("oracle").join(version).join("keys");
        let mut files = 0;
        for curve in ["P-256", "P-384", "P-521"] {
            let dir = keys.join(format!("SEC1-{curve}"));
            let pkcs8 = PrivateKey::from_pem(&fs::read(dir.join("priv.pem")).expect("priv.pem"))
                .expect("PKCS#8");
            let public = PublicKey::from_pem(&fs::read(dir.join("pub.pem")).expect("pub.pem"))
                .expect("SPKI");
            assert_eq!(pkcs8.public_key(), public);
            for key in [
                sec1_pem(&dir.join("priv-sec1.pem")),
                sec1_der(&dir.join("priv-sec1.der")),
            ] {
                assert!(key.to_der() == pkcs8.to_der(), "{curve}: the PKCS#8 key");
            }
            let no_public = sec1_pem(&dir.join("priv-sec1-no-public.pem"));
            assert!(matches!(
                no_public,
                PrivateKey::Ec {
                    public_key_included: false,
                    ..
                }
            ));
            let compressed = sec1_pem(&dir.join("priv-sec1-compressed.pem"));
            assert!(matches!(
                compressed,
                PrivateKey::Ec {
                    point_format: PointFormat::Compressed,
                    ..
                }
            ));
            for key in [&no_public, &compressed] {
                assert_eq!(key.public_key().to_der(), {
                    let mut point = public.clone();
                    if let (
                        PublicKey::Ec { point_format, .. },
                        PrivateKey::Ec {
                            point_format: form, ..
                        },
                    ) = (&mut point, key)
                    {
                        *point_format = *form;
                    }
                    point.to_der()
                });
            }
            files += 4;

            // 3.5.10's genpkey writes EC keys in SEC1 when asked for DER.
            if version == "3.5.10" {
                let key = sec1_der(&keys.join(curve).join("priv.der"));
                let public = PublicKey::from_der(
                    &fs::read(keys.join(curve).join("pub.der")).expect("pub.der"),
                );
                assert_eq!(Ok(key.public_key()), public, "{curve}");
                files += 1;
            }
        }
        let explicit = fs::read(keys.join("SEC1-P-256/priv-sec1-explicit.pem")).expect("explicit");
        assert_eq!(
            PrivateKey::from_sec1_pem(&explicit).map(drop),
            Err(Error::ExplicitParameters)
        );
        let expected = if version == "3.5.10" { 15 } else { 12 };
        assert_eq!(files, expected, "{version}");
        eprintln!(
            "{version}: {files} SEC1 key files round-trip, 1 with explicit parameters refused"
        );
    }
}

/// RSA and RSA-PSS keys, and EC keys for their SEC1 form, made here.
fn traditional_keys() -> Vec<(&'static str, PrivateKey)> {
    let rsa_key = || rsa::RsaPrivateKey::generate(2048, &rsa::F4, &mut SystemRng).expect("rng");
    let ec_key = |curve| ec::PrivateKey::generate(curve, &mut SystemRng).expect("rng");
    let sha256 =
        RsaPssParameters::new(HashAlgorithm::Sha256, HashAlgorithm::Sha256, 32).expect("SHA-2");
    let sha512 =
        RsaPssParameters::new(HashAlgorithm::Sha512, HashAlgorithm::Sha384, 0).expect("SHA-2");
    vec![
        ("RSA", PrivateKey::Rsa(rsa_key())),
        (
            "RSA-PSS",
            PrivateKey::RsaPss {
                key: rsa_key(),
                parameters: None,
            },
        ),
        (
            "RSA-PSS-defaults",
            PrivateKey::RsaPss {
                key: rsa_key(),
                parameters: Some(RsaPssParameters::default()),
            },
        ),
        (
            "RSA-PSS-sha256",
            PrivateKey::RsaPss {
                key: rsa_key(),
                parameters: Some(sha256),
            },
        ),
        (
            "RSA-PSS-sha512",
            PrivateKey::RsaPss {
                key: rsa_key(),
                parameters: Some(sha512),
            },
        ),
        ("P-256", ec_key(Curve::P256).into()),
        ("P-384", ec_key(Curve::P384).into()),
        ("P-521", ec_key(Curve::P521).into()),
        (
            "P-256-compressed",
            PrivateKey::Ec {
                key: ec_key(Curve::P256),
                point_format: PointFormat::Compressed,
                public_key_included: true,
            },
        ),
        (
            "P-256-no-public",
            PrivateKey::Ec {
                key: ec_key(Curve::P256),
                point_format: PointFormat::Uncompressed,
                public_key_included: false,
            },
        ),
    ]
}

/// Checks one RSA, RSA-PSS, or EC key in every form oxi-ssl writes for it
/// against one oracle; returns the comparisons made.
fn check_traditional(oracle: &Oracle, name: &str, key: &PrivateKey) -> usize {
    let dir = scratch(oracle, "traditional", name);
    let public = key.public_key();
    let public_der = public.to_der();
    let pem = key.to_pem();
    write(&dir.join("priv.pem"), pem.as_bytes());
    write(&dir.join("pub.pem"), public.to_pem().as_bytes());
    let mut checked = 0;
    let mut same = |args: &[&str], expected: &[u8], what: &str| {
        let output = stdout(oracle, &dir, args);
        assert!(output == expected, "{name}: {} {what}", oracle.version);
        checked += 1;
    };
    same(
        &["pkey", "-in", "priv.pem", "-check", "-noout"],
        b"Key is valid\n",
        "checks priv.pem",
    );
    same(
        &["pkey", "-in", "priv.pem", "-pubout", "-outform", "DER"],
        &public_der,
        "public key",
    );
    same(
        &["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER"],
        &public_der,
        "reads pub.pem",
    );
    same(
        &["pkey", "-in", "priv.pem"],
        pem.as_bytes(),
        "rewrites priv.pem",
    );
    match key {
        PrivateKey::Ec { .. } => {
            let sec1 = key.to_sec1_pem().expect("EC");
            write(&dir.join("sec1.pem"), sec1.as_bytes());
            write(&dir.join("sec1.der"), &key.to_sec1_der().expect("EC"));
            same(
                &["pkey", "-in", "sec1.pem", "-check", "-noout"],
                b"Key is valid\n",
                "checks sec1.pem",
            );
            same(
                &[
                    "pkey", "-inform", "DER", "-in", "sec1.der", "-pubout", "-outform", "DER",
                ],
                &public_der,
                "public key of sec1.der",
            );
            // 3.5.10 writes the point uncompressed when it turns a PKCS#8 key
            // into SEC1; 4.1.1 keeps its form, as oxi-ssl does.
            let traditional = stdout(oracle, &dir, &["pkey", "-in", "priv.pem", "-traditional"]);
            let compressed = matches!(
                key,
                PrivateKey::Ec {
                    point_format: PointFormat::Compressed,
                    ..
                }
            );
            if compressed && !oracle.at_least(4, 1) {
                let read = PrivateKey::from_sec1_pem(&traditional).expect("SEC1");
                let (
                    PrivateKey::Ec {
                        key: read_key,
                        point_format: PointFormat::Uncompressed,
                        ..
                    },
                    PrivateKey::Ec { key: ours, .. },
                ) = (&read, key)
                else {
                    panic!("{name}: {} keeps the compressed point", oracle.version);
                };
                assert_eq!(read_key.to_bytes().as_bytes(), ours.to_bytes().as_bytes());
            } else {
                assert!(
                    traditional == sec1.as_bytes(),
                    "{name}: {} writes SEC1",
                    oracle.version
                );
            }
            checked += 1;
            // `ec` puts the public key back into a key read without one;
            // `pkey -traditional` above leaves it out, as oxi-ssl does.
            let rewritten = stdout(oracle, &dir, &["ec", "-in", "sec1.pem", "-outform", "DER"]);
            let PrivateKey::Ec {
                public_key_included,
                ..
            } = key
            else {
                panic!("{name} is EC");
            };
            if *public_key_included {
                assert!(
                    rewritten == *key.to_sec1_der().expect("EC"),
                    "{name}: {} rewrites sec1.pem",
                    oracle.version
                );
            } else {
                let read = PrivateKey::from_sec1_der(&rewritten).expect("SEC1");
                assert!(matches!(
                    read,
                    PrivateKey::Ec {
                        public_key_included: true,
                        ..
                    }
                ));
                assert_eq!(read.public_key(), public, "{name}: {}", oracle.version);
            }
            checked += 1;
        }
        PrivateKey::Rsa(_) => {
            let pkcs1 = key.to_pkcs1_pem().expect("RSA");
            let pkcs1_public = public.to_pkcs1_pem().expect("RSA");
            write(&dir.join("pkcs1.pem"), pkcs1.as_bytes());
            write(&dir.join("pkcs1.der"), &key.to_pkcs1_der().expect("RSA"));
            write(&dir.join("rsapub.pem"), pkcs1_public.as_bytes());
            same(
                &["pkey", "-in", "pkcs1.pem", "-check", "-noout"],
                b"Key is valid\n",
                "checks pkcs1.pem",
            );
            same(
                &["pkey", "-in", "priv.pem", "-traditional"],
                pkcs1.as_bytes(),
                "writes PKCS#1",
            );
            same(
                &[
                    "rsa",
                    "-inform",
                    "DER",
                    "-in",
                    "pkcs1.der",
                    "-traditional",
                    "-outform",
                    "DER",
                ],
                &key.to_pkcs1_der().expect("RSA"),
                "rewrites pkcs1.der",
            );
            same(
                &[
                    "rsa",
                    "-RSAPublicKey_in",
                    "-in",
                    "rsapub.pem",
                    "-pubout",
                    "-outform",
                    "DER",
                ],
                &public_der,
                "reads RSA PUBLIC KEY",
            );
            same(
                &["rsa", "-in", "priv.pem", "-RSAPublicKey_out"],
                pkcs1_public.as_bytes(),
                "writes RSA PUBLIC KEY",
            );
        }
        PrivateKey::RsaPss { .. } => {
            // OpenSSL writes the RSAPublicKey of an RSA-PSS key under a label
            // that no reader takes, and oxi-ssl writes none.
            let written = stdout(
                oracle,
                &dir,
                &["rsa", "-in", "priv.pem", "-RSAPublicKey_out"],
            );
            assert!(
                written.starts_with(b"-----BEGIN RSA-PSS PUBLIC KEY-----\n"),
                "{name}"
            );
            assert!(matches!(public.to_pkcs1_der(), Err(Error::NoOutputFormat)));
            checked += 1;
        }
        _ => panic!("{name} has no traditional form"),
    }
    checked
}

#[test]
fn traditional_and_rsa_keys_round_trip_through_every_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let keys = traditional_keys();
    for oracle in &oracles {
        let checked: usize = keys
            .iter()
            .map(|(name, key)| check_traditional(oracle, name, key))
            .sum();
        // Four checks per key, then four more per EC key, five more for the
        // RSA key, and one more per RSA-PSS key.
        assert_eq!(checked, 10 * 4 + 5 * 4 + 5 + 4, "{}", oracle.version);
        eprintln!(
            "{}: {checked} comparisons over RSA, RSA-PSS, and SEC1 keys written here",
            oracle.version
        );
    }
}

/// Checks one key encrypted by oxi-ssl under `options` against one oracle,
/// and the oracle's encryption of it under the same scheme against
/// oxi-ssl; returns the comparisons made.
fn check_encrypted(
    oracle: &Oracle,
    name: &str,
    key: &PrivateKey,
    options: &EncryptOptions,
) -> usize {
    let dir = scratch(oracle, "encrypted", name);
    let pass = format!("pass:{PASSPHRASE}");
    let pem = key.to_pem();
    let public_der = key.public_key().to_der();
    write(&dir.join("priv.pem"), pem.as_bytes());
    let encrypted_pem = key
        .to_encrypted_pem(PASSPHRASE.as_bytes(), options, &mut SystemRng)
        .expect("encrypts");
    let encrypted_der = key
        .to_encrypted_der(PASSPHRASE.as_bytes(), options, &mut SystemRng)
        .expect("encrypts");
    write(&dir.join("enc.pem"), encrypted_pem.as_bytes());
    write(&dir.join("enc.der"), &encrypted_der);
    let rewritten = stdout(oracle, &dir, &["pkey", "-in", "enc.pem", "-passin", &pass]);
    assert!(
        rewritten == pem.as_bytes(),
        "{name}: {} decrypts enc.pem",
        oracle.version
    );
    let derived = stdout(
        oracle,
        &dir,
        &[
            "pkey", "-inform", "DER", "-in", "enc.der", "-passin", &pass, "-pubout", "-outform",
            "DER",
        ],
    );
    assert!(
        derived == public_der,
        "{name}: {} decrypts enc.der",
        oracle.version
    );
    let wrong = run(
        oracle,
        &dir,
        &["pkey", "-in", "enc.pem", "-passin", "pass:wrong", "-noout"],
    );
    assert!(
        !wrong.status.success(),
        "{name}: {} takes a wrong passphrase",
        oracle.version
    );

    // Both oracles corrupt their heap as they write PBES2 under the Triple
    // DES key wrap, and abort on some passphrases and PRFs (3.5.10 on
    // every one tried); they read it reliably, so only that way is checked.
    if options.cipher == Pbes2Cipher::DesEde3Wrap {
        return 3;
    }
    let iterations = options.iterations.to_string();
    let by_oracle = stdout(
        oracle,
        &dir,
        &[
            "pkcs8",
            "-topk8",
            "-in",
            "priv.pem",
            "-v2",
            options.cipher.name(),
            "-v2prf",
            options.prf.name(),
            "-iter",
            &iterations,
            "-passout",
            &pass,
        ],
    );
    let read = PrivateKey::from_encrypted_pem(&by_oracle, PASSPHRASE.as_bytes())
        .unwrap_or_else(|err| panic!("{name}: {}: {err}", oracle.version));
    assert!(
        read.to_der() == key.to_der(),
        "{name}: {} encryption reads",
        oracle.version
    );
    let parameters = EncryptedPrivateKeyInfo::from_der(
        oxi_ssl::pem::decode_labeled(&by_oracle, "ENCRYPTED PRIVATE KEY")
            .expect("PEM")
            .contents(),
    )
    .and_then(|info| info.parameters())
    .expect("PBES2");
    assert_eq!(
        (parameters.cipher, parameters.prf, parameters.iterations),
        (options.cipher, options.prf, options.iterations),
        "{name}: {}",
        oracle.version
    );
    assert_eq!(
        PrivateKey::from_encrypted_pem(&by_oracle, b"wrong").map(drop),
        Err(Error::DecryptionFailed)
    );
    5
}

#[test]
fn encrypted_keys_round_trip_through_every_oracle() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    let mut keys = keys();
    keys.extend(
        traditional_keys()
            .into_iter()
            .filter(|(name, _)| name.starts_with("RSA"))
            .map(|(name, key)| (name.to_string(), key)),
    );
    let schemes: Vec<(Pbes2Cipher, Pbkdf2Prf)> = Pbes2Cipher::ALL
        .into_iter()
        .flat_map(|cipher| Pbkdf2Prf::all().map(move |prf| (cipher, prf)))
        .collect();
    let options = |index: usize| {
        let (cipher, prf) = schemes[index % schemes.len()];
        let mut options = EncryptOptions::default();
        options.cipher = cipher;
        options.prf = prf;
        options.iterations = NonZeroU32::new([2048, 1, 3000][index % 3]).expect("nonzero");
        options
    };
    let ed25519 = PrivateKey::from(ed25519::SigningKey::generate(&mut SystemRng).expect("rng"));
    for oracle in &oracles {
        let mut checked = 0;
        for (index, (name, key)) in keys.iter().enumerate() {
            checked += check_encrypted(oracle, name, key, &options(index));
        }
        for index in 0..schemes.len() {
            let name = format!("ED25519-scheme-{index}");
            checked += check_encrypted(oracle, &name, &ed25519, &options(index));
        }
        // Every key, the five RSA keys, and ED25519, whose 48 bytes of
        // PKCS#8 KW and the Triple DES wrap take, under each of the 51
        // ciphers and 12 PRFs, two comparisons fewer under the Triple DES
        // wrap, which the oracles only read.
        assert_eq!(
            checked,
            (27 + 5 + 51 * 12) * 5 - 12 * 2,
            "{}",
            oracle.version
        );
        eprintln!(
            "{}: {checked} comparisons over keys encrypted by each side",
            oracle.version
        );
    }
}

/// The SEC1, PKCS#1, and encrypted BER edge cases write back as the DER
/// of the same key.
#[test]
fn traditional_and_encrypted_ber_files_write_back_as_der() {
    let cases = cases();
    let ed25519_v1 = PrivateKey::from(ed25519::SigningKey::from_seed(&ED25519_SEED)).to_der();
    let mut written = 0;
    for case in cases.iter().filter(|case| case.name.starts_with("BER: ")) {
        let (der, expected): (Vec<u8>, &[u8]) = match case.form {
            Form::Sec1 => (
                PrivateKey::from_sec1_der(&case.der)
                    .and_then(|key| key.to_sec1_der())
                    .map(|der| der.to_vec())
                    .expect("reads"),
                find(&cases, "SEC1, as OpenSSL writes it"),
            ),
            Form::Pkcs1 => (
                PrivateKey::from_pkcs1_der(&case.der)
                    .and_then(|key| key.to_pkcs1_der())
                    .map(|der| der.to_vec())
                    .expect("reads"),
                find(&cases, "PKCS#1, as OpenSSL writes it"),
            ),
            Form::Pkcs1Public => (
                PublicKey::from_pkcs1_der(&case.der)
                    .and_then(|key| key.to_pkcs1_der())
                    .expect("reads"),
                find(&cases, "RSAPublicKey, as OpenSSL writes it"),
            ),
            Form::Encrypted(passphrase) => (
                PrivateKey::from_encrypted_der(&case.der, passphrase.as_bytes())
                    .map(|key| key.to_der().to_vec())
                    .expect("reads"),
                &ed25519_v1,
            ),
            Form::Pkcs8 | Form::Spki => continue,
        };
        assert_eq!(der, expected, "{}", case.name);
        written += 1;
    }
    assert_eq!(written, 6);
    eprintln!("{written} BER SEC1, PKCS#1, and encrypted key files written back as DER");
}

/// Fills every request with one byte value.
struct Repeating(u8);

impl Rng for Repeating {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        dest.fill(self.0);
        Ok(())
    }
}

/// Fails every request.
struct Failing;

impl Rng for Failing {
    fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RandError> {
        Err(RandError::EntropyUnavailable)
    }
}

#[test]
fn the_pairwise_test_draws_its_message_from_the_rng() {
    let crafted = crafted_ml_kem_key();
    let options = DecodeOptions::default();
    // The crafted key passes a pairwise test whose message is the one it
    // was crafted against, and fails one with any other message.
    assert!(PrivateKey::from_der_with(&crafted, &options, &mut Repeating(0x5a)).is_ok());
    assert_eq!(
        PrivateKey::from_der_with(&crafted, &options, &mut Repeating(0x5b)).err(),
        Some(Error::KeyMismatch)
    );
    for _ in 0..16 {
        assert_eq!(
            PrivateKey::from_der(&crafted).err(),
            Some(Error::KeyMismatch)
        );
    }

    // A generator that fails fails the read; the test is never skipped.
    let failed = Some(Error::Rng(RandError::EntropyUnavailable));
    assert_eq!(
        PrivateKey::from_der_with(&crafted, &options, &mut Failing).err(),
        failed
    );
    let honest = fixture("ML-KEM-512/priv-priv-only.der");
    assert_eq!(
        PrivateKey::from_der_with(&honest, &options, &mut Failing).err(),
        failed
    );
    assert!(PrivateKey::from_der_with(&honest, &options, &mut SystemRng).is_ok());

    // Keys read from their seed, and other algorithms, draw nothing.
    for file in [
        "ML-KEM-512/priv.der",
        "ML-KEM-512/priv-seed-only.der",
        "ML-DSA-44/priv-priv-only.der",
        "ED25519/priv.der",
    ] {
        let der = fixture(file);
        let read = PrivateKey::from_der_with(&der, &options, &mut Failing);
        assert!(read.is_ok(), "{file}: {:?}", read.err());
    }
}
