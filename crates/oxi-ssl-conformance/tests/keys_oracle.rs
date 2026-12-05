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
//! The edge cases are the `live` rows of docs/research/key-formats.md,
//! among them every input the two reviews of the PKCS#8 layer built: the
//! container's versions and fields, its attributes, its BER encodings,
//! parameters, trailing bytes, EC scalars, curves and point forms, the ML-KEM and ML-DSA forms,
//! and an ML-KEM key crafted to pass a pairwise test with a fixed message.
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

use oxi_ssl::asn1::{Class, Error as DerError, ObjectIdentifier, Tag};
use oxi_ssl::pkcs::{
    DecodeOptions, EncodeOptions, Error, KeyAlgorithm, MlKeyFormat, PointFormat, PrivateKey,
    PrivateKeyInfo, PublicKey,
};
use oxi_ssl::pkey::ec::{self, Curve};
use oxi_ssl::pkey::{ed448, ed25519, ml_dsa, ml_kem, slh_dsa, x448, x25519};
use oxi_ssl::rand::{Error as RandError, Rng, SystemRng};
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, hex, oracles};

fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output()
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
}

use Verdict::{Read, Refused};

/// One hand-built key file: oxi-ssl's result for it, down to the error, and
/// whether the oracle reads it.
struct Case {
    name: &'static str,
    der: Vec<u8>,
    public: bool,
    prefer_seed: bool,
    oxi: Result<(), Error>,
    oracle: Verdict,
}

impl Case {
    fn private(name: &'static str, der: Vec<u8>, oxi: Result<(), Error>, oracle: Verdict) -> Self {
        Self {
            name,
            der,
            public: false,
            prefer_seed: true,
            oxi,
            oracle,
        }
    }

    fn public(name: &'static str, der: Vec<u8>, oxi: Result<(), Error>, oracle: Verdict) -> Self {
        Self {
            public: true,
            ..Self::private(name, der, oxi, oracle)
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
        if self.public {
            return PublicKey::from_der(&self.der).map(drop);
        }
        let mut options = DecodeOptions::default();
        options.prefer_seed = self.prefer_seed;
        PrivateKey::from_der_with(&self.der, &options, &mut SystemRng).map(drop)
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

fn cases() -> Vec<Case> {
    [
        containers(),
        attributes(),
        ber(),
        curves(),
        ec(),
        post_quantum(),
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
            let mut args = vec!["pkey", "-inform", "DER", "-in", &file, "-noout"];
            if case.public {
                args.push("-pubin");
            }
            if !case.prefer_seed {
                args.extend(["-provparam", "ml-kem.prefer_seed=no"]);
                args.extend(["-provparam", "ml-dsa.prefer_seed=no"]);
            }
            let verdict = if run(oracle, &dir, &args).status.success() {
                Read
            } else {
                Refused
            };
            if verdict != case.oracle {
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
        .filter(|case| case.name.starts_with("BER: ") && case.oxi.is_ok())
        .collect();
    let expected = |case: &Case| if case.public { &spki } else { &v1 };
    for case in &read {
        let written = if case.public {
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
            if case.public {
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
