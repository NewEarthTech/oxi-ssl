//! ML-KEM (FIPS 203) against the `openssl` oracles and their committed
//! fixtures, through `oxi_ssl::pkey::ml_kem`.
//!
//! The fixtures in `vectors/oracle/<version>/keys/ML-KEM-*/` come from a
//! fixed seed and a fixed `hexikme` (docs/research/pqc-oracle.md): the seed
//! must give the oracle's keys, the `hexikme` its ciphertext and secret, and
//! decapsulation its secrets, the implicit-rejection one included.
//!
//! Against each live oracle, every round runs both directions: the oracle
//! encapsulates to a key oxi-ssl generated, at random and with `hexikme`
//! (which must give the same ciphertext and secret byte for byte), and
//! oxi-ssl encapsulates to a key the oracle generated, which the oracle
//! decapsulates. Keys cross as DER: the raw encapsulation key is the BIT
//! STRING of the SPKI, and the oracle's private key is a PKCS#8 holding the
//! seed and the expanded key (RFC 9935).
//!
//! An expanded key whose ŝ holds a coefficient at or above q is refused by
//! oxi-ssl and by every oracle, which both take the same key unchanged.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::asn1::{BitString, Error as DerError, ObjectIdentifier, OctetString, Reader, Writer};
use oxi_ssl::pkey::ml_kem::{DecapsulationKey, EncapsulationKey, Error, ParameterSet, SEED_LEN};
use oxi_ssl::rand::{Rng, SystemRng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

/// The fixture folders, one per oracle release.
const FIXTURE_FOLDERS: [&str; 2] = ["4.1.1", "3.5.10"];
/// Comparisons each fixture folder gives per parameter set.
const FIXTURE_CHECKS: usize = 6;
/// Rounds against each live oracle per parameter set.
const ROUNDS: usize = 8;
/// Comparisons each live round makes.
const ROUND_CHECKS: usize = 5;
/// Coefficients of ŝ that are not reduced: q, and the largest value a 12-bit
/// field holds.
const UNREDUCED: [u16; 2] = [3329, 4095];
/// Keys each check of an unreduced ŝ tries: the key unchanged, then each
/// value of [`UNREDUCED`] at the first and at the last coefficient of ŝ.
const UNREDUCED_KEYS: usize = 1 + 2 * UNREDUCED.len();

fn oid(set: ParameterSet) -> ObjectIdentifier {
    ObjectIdentifier::from_dotted(match set {
        ParameterSet::MlKem512 => "2.16.840.1.101.3.4.4.1",
        ParameterSet::MlKem768 => "2.16.840.1.101.3.4.4.2",
        ParameterSet::MlKem1024 => "2.16.840.1.101.3.4.4.3",
        _ => panic!("no OID for {}", set.name()),
    })
}

fn der<T>(result: Result<T, DerError>) -> T {
    result.unwrap_or_else(|err| panic!("DER: {err}"))
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

fn seed_array(bytes: &[u8]) -> [u8; SEED_LEN] {
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("seed of {} bytes", bytes.len()))
}

/// The raw encapsulation key in an SPKI: `SEQUENCE { SEQUENCE { OID },
/// BIT STRING }`, parameters absent.
fn spki_key(set: ParameterSet, spki: &[u8]) -> Vec<u8> {
    let mut outer = Reader::new(spki);
    let mut info = der(outer.read_sequence());
    let mut algorithm = der(info.read_sequence());
    assert_eq!(der(algorithm.read::<ObjectIdentifier>()), oid(set));
    der(algorithm.finish());
    let key = der(info.read::<BitString>());
    der(info.finish());
    der(outer.finish());
    assert_eq!(key.unused_bits(), 0);
    key.as_bytes().to_vec()
}

/// An SPKI holding `ek`, as the oracle writes one.
fn spki(set: ParameterSet, ek: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.sequence(|w| w.write(&oid(set)));
        w.write(&der(BitString::new(0, ek)));
    });
    writer.into_vec()
}

/// The seed and expanded key of a PKCS#8 private key in the `both` form:
/// `SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { SEQUENCE {
/// OCTET STRING seed, OCTET STRING expandedKey } } }`.
fn pkcs8_seed_and_expanded(set: ParameterSet, pkcs8: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut outer = Reader::new(pkcs8);
    let mut info = der(outer.read_sequence());
    assert_eq!(der(info.read::<u64>()), 0, "PKCS#8 version");
    let mut algorithm = der(info.read_sequence());
    assert_eq!(der(algorithm.read::<ObjectIdentifier>()), oid(set));
    der(algorithm.finish());
    let private_key = der(info.read::<OctetString>());
    der(info.finish());
    der(outer.finish());
    let mut inner = Reader::new(private_key.as_bytes());
    let mut both = der(inner.read_sequence());
    let seed = der(both.read::<OctetString>()).as_bytes().to_vec();
    let expanded = der(both.read::<OctetString>()).as_bytes().to_vec();
    der(both.finish());
    der(inner.finish());
    (seed, expanded)
}

/// A PKCS#8 private key in the `priv-only` form, the expanded key alone:
/// `SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { OCTET STRING
/// expandedKey } }`.
fn pkcs8_expanded(set: ParameterSet, expanded: &[u8]) -> Vec<u8> {
    let mut inner = Writer::new();
    inner.write(&OctetString::new(expanded));
    let inner = inner.into_vec();
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&0u64);
        w.sequence(|w| w.write(&oid(set)));
        w.write(&OctetString::new(&inner));
    });
    writer.into_vec()
}

/// `dk` with coefficient `index` of ŝ, a 12-bit field of ByteEncode12, set
/// to `value`.
fn with_s_hat_coefficient(dk: &[u8], index: usize, value: u16) -> Vec<u8> {
    let mut dk = dk.to_vec();
    let at = index / 2 * 3;
    let [low, high] = value.to_le_bytes();
    if index.is_multiple_of(2) {
        dk[at] = low;
        dk[at + 1] = (dk[at + 1] & 0xf0) | high;
    } else {
        dk[at + 1] = (dk[at + 1] & 0x0f) | (low << 4);
        dk[at + 2] = (value >> 4) as u8;
    }
    dk
}

/// The expanded key of the 4.1.1 fixture, unchanged first, then with each
/// value of [`UNREDUCED`] at the first and the last coefficient of ŝ.
fn unreduced_keys(set: ParameterSet) -> Vec<Vec<u8>> {
    let dir = vectors_dir()
        .join("oracle")
        .join(FIXTURE_FOLDERS[0])
        .join("keys")
        .join(set.name());
    let (_, expanded) = pkcs8_seed_and_expanded(set, &read(&dir.join("priv.der")));
    let last = 256 * (set.encapsulation_key_len() / 384) - 1;
    let mut keys = vec![expanded.clone()];
    for value in UNREDUCED {
        for index in [0, last] {
            keys.push(with_s_hat_coefficient(&expanded, index, value));
        }
    }
    keys
}

/// oxi-ssl takes the unchanged key and refuses the others. Returns the
/// keys checked.
fn check_unreduced_s_hat(set: ParameterSet) -> usize {
    let keys = unreduced_keys(set);
    let (unchanged, unreduced) = keys.split_at(1);
    let dk = DecapsulationKey::from_expanded(set, &unchanged[0])
        .unwrap_or_else(|err| panic!("{}: {err}", set.name()));
    assert_eq!(*dk.to_expanded(), unchanged[0], "{}", set.name());
    for key in unreduced {
        assert_eq!(
            DecapsulationKey::from_expanded(set, key).err(),
            Some(Error::KeyModulus),
            "{}: unreduced s-hat accepted",
            set.name()
        );
    }
    keys.len()
}

/// `oracle` reads the unchanged key and refuses the others. Returns the
/// keys checked.
fn oracle_unreduced_s_hat(oracle: &Oracle, dir: &Path, set: ParameterSet) -> usize {
    let keys = unreduced_keys(set);
    for (index, key) in keys.iter().enumerate() {
        let path = dir.join(format!("unreduced-{index}.der"));
        write(&path, &pkcs8_expanded(set, key));
        let output = oracle
            .command()
            .args(["pkey", "-inform", "DER", "-noout", "-in"])
            .arg(&path)
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
        assert_eq!(
            output.status.success(),
            index == 0,
            "{} {}: key {index}\n{}",
            oracle.version,
            set.name(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    keys.len()
}

/// The fixtures' `hexikme`: bytes 0x80 to 0x9f.
fn fixture_m() -> [u8; 32] {
    core::array::from_fn(|i| 0x80 + i as u8)
}

/// Checks one fixture folder's keys for `set`. Returns the comparisons made.
fn check_fixtures(folder: &str, set: ParameterSet) -> usize {
    let dir = vectors_dir()
        .join("oracle")
        .join(folder)
        .join("keys")
        .join(set.name());
    let seed_hex = String::from_utf8(read(&dir.join("seed.hex"))).unwrap_or_default();
    let seed = seed_array(&hex(seed_hex.trim()).unwrap_or_else(|| panic!("{folder}: seed.hex")));
    let dk = DecapsulationKey::from_seed(set, &seed);
    let at = format!("{folder} {}", set.name());

    let ek = spki_key(set, &read(&dir.join("pub.der")));
    assert_eq!(dk.encapsulation_key().as_bytes(), ek, "{at}: pub.der");

    let (oracle_seed, expanded) = pkcs8_seed_and_expanded(set, &read(&dir.join("priv.der")));
    assert_eq!(oracle_seed, seed, "{at}: seed in priv.der");
    assert_eq!(
        *dk.to_expanded(),
        expanded,
        "{at}: expanded key in priv.der"
    );

    let (c, k) = dk.encapsulation_key().encapsulate_internal(&fixture_m());
    assert_eq!(c, read(&dir.join("ct.bin")), "{at}: ct.bin");
    assert_eq!(k.as_bytes()[..], read(&dir.join("ss.bin")), "{at}: ss.bin");

    let decapsulated = dk
        .decapsulate(&read(&dir.join("ct.bin")))
        .unwrap_or_else(|err| panic!("{at}: {err}"));
    assert_eq!(
        decapsulated.as_bytes()[..],
        read(&dir.join("ss-decap.bin")),
        "{at}: ss-decap.bin"
    );

    let rejected = dk
        .decapsulate(&read(&dir.join("ct-corrupt.bin")))
        .unwrap_or_else(|err| panic!("{at}: {err}"));
    assert_eq!(
        rejected.as_bytes()[..],
        read(&dir.join("ss-reject.bin")),
        "{at}: ss-reject.bin"
    );
    FIXTURE_CHECKS
}

/// Runs `openssl <args>` in `dir` and requires it to succeed.
fn run(oracle: &Oracle, dir: &Path, args: &[&str]) {
    let output = oracle
        .command()
        .current_dir(dir)
        .args(args)
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    assert!(
        output.status.success(),
        "{}: openssl {}\n{}",
        oracle.version,
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// One round of exchanges with `oracle` in `dir`. Returns the comparisons
/// made.
fn live_round(oracle: &Oracle, dir: &Path, set: ParameterSet) -> usize {
    let mut rng = SystemRng;
    let at = format!("{} {}", oracle.version, set.name());

    // The oracle encapsulates to a key oxi-ssl generated, and oxi-ssl
    // decapsulates.
    let dk = DecapsulationKey::generate(set, &mut rng).unwrap_or_else(|err| panic!("{err}"));
    let ek = dk.encapsulation_key();
    write(&dir.join("oxi-pub.der"), &spki(set, ek.as_bytes()));
    let encap = [
        "pkeyutl",
        "-encap",
        "-pubin",
        "-inkey",
        "oxi-pub.der",
        "-keyform",
        "DER",
    ];
    run(
        oracle,
        dir,
        &[&encap[..], &["-out", "ct.bin", "-secret", "ss.bin"]].concat(),
    );
    let k = dk
        .decapsulate(&read(&dir.join("ct.bin")))
        .unwrap_or_else(|err| panic!("{at}: {err}"));
    assert_eq!(
        k.as_bytes()[..],
        read(&dir.join("ss.bin")),
        "{at}: oracle encapsulation"
    );

    // With `hexikme` the oracle's encapsulation is Encaps_internal on m.
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m).unwrap_or_else(|err| panic!("{err}"));
    let ikme = format!("hexikme:{}", to_hex(&m));
    let options = [
        "-pkeyopt",
        &ikme,
        "-out",
        "ct-ikme.bin",
        "-secret",
        "ss-ikme.bin",
    ];
    run(oracle, dir, &[&encap[..], &options].concat());
    let (c, k) = ek.encapsulate_internal(&m);
    assert_eq!(
        c,
        read(&dir.join("ct-ikme.bin")),
        "{at}: ciphertext for m = {}",
        to_hex(&m)
    );
    assert_eq!(
        k.as_bytes()[..],
        read(&dir.join("ss-ikme.bin")),
        "{at}: secret for m = {}",
        to_hex(&m)
    );

    // oxi-ssl encapsulates to a key the oracle generated, and the oracle
    // decapsulates. The oracle's seed gives oxi-ssl the same key.
    run(
        oracle,
        dir,
        &[
            "genpkey",
            "-algorithm",
            set.name(),
            "-outform",
            "DER",
            "-out",
            "priv.der",
        ],
    );
    let pub_args = [
        "pkey", "-inform", "DER", "-in", "priv.der", "-pubout", "-outform", "DER", "-out",
        "pub.der",
    ];
    run(oracle, dir, &pub_args);
    let oracle_ek = spki_key(set, &read(&dir.join("pub.der")));
    let (seed, expanded) = pkcs8_seed_and_expanded(set, &read(&dir.join("priv.der")));
    let same_key = DecapsulationKey::from_seed(set, &seed_array(&seed));
    assert_eq!(
        same_key.encapsulation_key().as_bytes(),
        oracle_ek,
        "{at}: key from the oracle's seed"
    );
    assert_eq!(
        *same_key.to_expanded(),
        expanded,
        "{at}: expanded key from the oracle's seed"
    );

    let ek =
        EncapsulationKey::from_bytes(set, &oracle_ek).unwrap_or_else(|err| panic!("{at}: {err}"));
    let (c, k) = ek
        .encapsulate(&mut rng)
        .unwrap_or_else(|err| panic!("{err}"));
    write(&dir.join("oxi-ct.bin"), &c);
    let decap = [
        "pkeyutl", "-decap", "-inkey", "priv.der", "-keyform", "DER", "-in",
    ];
    run(
        oracle,
        dir,
        &[&decap[..], &["oxi-ct.bin", "-secret", "oxi-ss.bin"]].concat(),
    );
    assert_eq!(
        read(&dir.join("oxi-ss.bin")),
        k.as_bytes()[..],
        "{at}: oracle decapsulation"
    );

    // Both reject a corrupted ciphertext to the same secret.
    let mut corrupt = c;
    corrupt[0] ^= 1;
    write(&dir.join("oxi-ct-corrupt.bin"), &corrupt);
    run(
        oracle,
        dir,
        &[
            &decap[..],
            &["oxi-ct-corrupt.bin", "-secret", "oxi-ss-reject.bin"],
        ]
        .concat(),
    );
    let rejected = same_key
        .decapsulate(&corrupt)
        .unwrap_or_else(|err| panic!("{at}: {err}"));
    assert_ne!(rejected, k, "{at}: corrupted ciphertext accepted");
    assert_eq!(
        read(&dir.join("oxi-ss-reject.bin")),
        rejected.as_bytes()[..],
        "{at}: implicit rejection"
    );
    ROUND_CHECKS
}

fn scratch_dir(set: ParameterSet, index: usize) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("ml_kem_oracle")
        .join(set.name())
        .join(index.to_string());
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

fn check(set: ParameterSet) {
    let fixtures: usize = FIXTURE_FOLDERS
        .iter()
        .map(|folder| check_fixtures(folder, set))
        .sum();
    assert_eq!(fixtures, FIXTURE_FOLDERS.len() * FIXTURE_CHECKS);
    assert_eq!(check_unreduced_s_hat(set), UNREDUCED_KEYS);

    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!(
            "SKIP: {}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH",
            set.name()
        );
        return;
    }
    for (index, oracle) in oracles.iter().enumerate() {
        let dir = scratch_dir(set, index);
        let checks: usize = (0..ROUNDS).map(|_| live_round(oracle, &dir, set)).sum();
        assert_eq!(checks, ROUNDS * ROUND_CHECKS, "{}", oracle.version);
        let refused = oracle_unreduced_s_hat(oracle, &dir, set);
        assert_eq!(refused, UNREDUCED_KEYS, "{}", oracle.version);
        eprintln!(
            "{}: {checks} comparisons and {refused} unreduced-s-hat keys with {}",
            set.name(),
            oracle.version
        );
    }
}

#[test]
fn ml_kem_512_matches_the_oracles() {
    check(ParameterSet::MlKem512);
}

#[test]
fn ml_kem_768_matches_the_oracles() {
    check(ParameterSet::MlKem768);
}

#[test]
fn ml_kem_1024_matches_the_oracles() {
    check(ParameterSet::MlKem1024);
}
