//! ML-DSA (FIPS 204) against the `openssl` oracles.
//!
//! The committed fixtures under `vectors/oracle/<version>/keys/ML-DSA-*`
//! come from the seed 00 01 .. 1f (docs/research/pqc-oracle.md): the same
//! seed gives the same public and expanded private key here, and each
//! signature the oracle made, deterministic, with a context, with test
//! entropy, with `message-encoding:0`, and over a caller's μ, matches byte
//! for byte.
//!
//! The live tests run every oracle from `oracles()`. Each oracle generates
//! a key from a seed, signs with each `-pkeyopt` that fixes rnd, and the
//! matching function here gives the same bytes. Each oracle verifies the
//! hedged signatures made here, with and without a context and over μ, and
//! refuses a changed one. Both sides refuse an expanded private key whose
//! tr or t0 is inconsistent and accept one whose K changed. Of two keys
//! whose s2 changed and whose t0 is computed from the new s2, both sides
//! accept the one within [−η, η] and refuse the one outside it.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey};
use oxi_ssl::rand::{self, Rng, SystemRng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

/// The oracle releases whose fixtures are committed.
const FIXTURE_VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];
/// The context string of the fixture `sig-det-ctx.bin`.
const FIXTURE_CONTEXT: &[u8] = b"oxi-ssl";
/// The rnd of the fixture `sig-entropy.bin`: 20 21 .. 3f.
const FIXTURE_ENTROPY: [u8; 32] = sequence(0x20);
/// The rnd the live tests give the oracle.
const LIVE_ENTROPY: [u8; 32] = sequence(0x80);
/// The seed the live tests generate their keys from.
const LIVE_SEED: [u8; 32] = sequence(0xc0);

/// 32 bytes counting up from `first`.
const fn sequence(first: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        bytes[i] = first.wrapping_add(i as u8);
        i += 1;
    }
    bytes
}

/// A generator that yields one fixed rnd, once.
struct FixedRng(Option<[u8; 32]>);

impl Rng for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        let rnd = self.0.take().expect("signing draws rnd once");
        dest.copy_from_slice(&rnd);
        Ok(())
    }
}

/// k, ℓ, η, and the bits of a packed s1 or s2 coefficient (FIPS 204
/// Table 1).
fn shape(set: ParameterSet) -> (usize, usize, i32, usize) {
    match set {
        ParameterSet::MlDsa44 => (4, 4, 2, 3),
        ParameterSet::MlDsa65 => (6, 5, 4, 4),
        ParameterSet::MlDsa87 => (8, 7, 2, 3),
        other => panic!("no shape for {other:?}"),
    }
}

/// The `width`-bit field at bit `at` of a little-endian bit string.
fn field(bytes: &[u8], at: usize, width: usize) -> i32 {
    (0..width).fold(0, |value, i| {
        let bit = at + i;
        value | i32::from(bytes[bit / 8] >> (bit % 8) & 1) << i
    })
}

/// Writes `value` into the `width`-bit field at bit `at`.
fn set_field(bytes: &mut [u8], at: usize, width: usize, value: i32) {
    for i in 0..width {
        let bit = at + i;
        bytes[bit / 8] &= !(1 << (bit % 8));
        bytes[bit / 8] |= u8::from(value >> i & 1 == 1) << (bit % 8);
    }
}

/// The expanded key `sk`, whose public key is `pk`, with the first
/// coefficient of s2[0] stored as `packed` (s = η − `packed`) and t0
/// recomputed to match: t = As1 + s2 moves by the same amount in that
/// coefficient, and the coefficient is the first one where Power2Round
/// keeps t1, so the public key and tr stand and the key stays consistent.
fn with_s2(set: ParameterSet, sk: &[u8], pk: &[u8], packed: impl Fn(i32) -> i32) -> Vec<u8> {
    const Q: i32 = 8_380_417;
    let (k, l, _, bits) = shape(set);
    let s2_start = (128 + l * 32 * bits) * 8;
    let t0_start = (128 + (k + l) * 32 * bits) * 8;
    for i in 0..256 {
        let old = field(sk, s2_start + i * bits, bits);
        let new = packed(old);
        let t1 = field(&pk[32..], i * 10, 10);
        let t0 = (1 << 12) - field(sk, t0_start + i * 13, 13);
        let t = ((t1 << 13) + t0 + old - new).rem_euclid(Q);
        let new_t0 = (t + (1 << 12) - 1).rem_euclid(1 << 13) - ((1 << 12) - 1);
        if (t - new_t0) >> 13 == t1 {
            let mut changed = sk.to_vec();
            set_field(&mut changed, s2_start + i * bits, bits, new);
            set_field(&mut changed, t0_start + i * 13, 13, (1 << 12) - new_t0);
            return changed;
        }
    }
    panic!("every coefficient of s2[0] moves t1");
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

/// The last `len` bytes of `bytes`: the raw key at the end of its DER
/// encoding (a SubjectPublicKeyInfo, or a PKCS#8 privateKey whose content
/// ends with the expanded key).
fn tail(bytes: &[u8], len: usize) -> &[u8] {
    &bytes[bytes.len() - len..]
}

/// Checks the fixtures of one oracle release; returns how many it checked.
fn check_fixtures(set: ParameterSet, version: &str) -> usize {
    let oracle_dir = vectors_dir().join("oracle").join(version);
    let dir = oracle_dir.join("keys").join(set.name());
    let inputs = oracle_dir.join("inputs");
    let seed_hex = fs::read_to_string(dir.join("seed.hex")).expect("seed.hex");
    let seed: [u8; 32] = hex(seed_hex.trim())
        .and_then(|seed| seed.try_into().ok())
        .expect("a 32-byte hex seed");
    let key = SigningKey::from_seed(set, &seed);
    let public = key.verifying_key();
    let message = read(&inputs.join("msg.txt"));
    let mu: [u8; 64] = read(&inputs.join("mu.bin")).try_into().expect("64-byte mu");
    let context = FIXTURE_CONTEXT;
    let pub_der = read(&dir.join("pub.der"));
    assert_eq!(
        public.as_bytes(),
        tail(&pub_der, set.public_key_len()),
        "{version} pk"
    );
    let priv_der = read(&dir.join("priv-bare-priv.der"));
    assert_eq!(
        key.to_expanded()[..],
        *tail(&priv_der, set.private_key_len()),
        "{version} sk"
    );
    let entropy = &mut FixedRng(Some(FIXTURE_ENTROPY));
    let signatures = [
        ("sig-det.bin", key.sign_deterministic(&message, b"")),
        ("sig-det-ctx.bin", key.sign_deterministic(&message, context)),
        ("sig-entropy.bin", key.sign(&message, b"", entropy)),
        ("sig-msgenc0.bin", key.sign_internal(&message, &[0; 32])),
        ("sig-mu.bin", key.sign_mu(&mu, &[0; 32])),
    ];
    for (name, signature) in &signatures {
        let signature = signature
            .as_ref()
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(*signature, read(&dir.join(name)), "{version} {name}");
    }
    let [det, det_ctx, entropy, msgenc0, mu_sig] = signatures.map(|(_, sig)| sig.expect("signed"));
    assert_eq!(public.verify(&message, b"", &det), Ok(()));
    assert_eq!(public.verify(&message, context, &det_ctx), Ok(()));
    assert!(public.verify(&message, b"", &det_ctx).is_err());
    assert_eq!(public.verify(&message, b"", &entropy), Ok(()));
    assert_eq!(public.verify_internal(&message, &msgenc0), Ok(()));
    assert_eq!(public.verify_mu(&mu, &mu_sig), Ok(()));
    2 + 5
}

/// Runs `openssl` with `args` in `dir`, ignoring any configuration file.
fn run(oracle: &Oracle, dir: &Path, args: &[&str]) -> Output {
    oracle
        .command()
        .args(args)
        .current_dir(dir)
        .env("OPENSSL_CONF", "/dev/null")
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()))
}

/// Runs `openssl` and panics unless it succeeds.
fn run_ok(oracle: &Oracle, dir: &Path, args: &[&str]) {
    let output = run(oracle, dir, args);
    assert!(
        output.status.success(),
        "{} {args:?}: {}",
        oracle.version,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Whether the oracle verifies `signature` (written to `sig.bin`) over the
/// file `input`, with extra `-pkeyopt` options.
fn oracle_verifies(oracle: &Oracle, dir: &Path, input: &str, sig: &[u8], opts: &[&str]) -> bool {
    write(&dir.join("sig.bin"), sig);
    let mut args = vec![
        "pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem", "-in", input, "-sigfile", "sig.bin",
    ];
    for opt in opts {
        args.extend(["-pkeyopt", opt]);
    }
    let output = run(oracle, dir, &args);
    let verified = output
        .stdout
        .starts_with(b"Signature Verified Successfully");
    assert_eq!(verified, output.status.success(), "{args:?}");
    verified
}

/// The oracle's signature of the file `input` with `-pkeyopt` options.
fn oracle_signs(oracle: &Oracle, dir: &Path, input: &str, opts: &[&str]) -> Vec<u8> {
    let mut args = vec!["pkeyutl", "-sign", "-inkey", "priv.pem", "-in", input];
    for opt in opts {
        args.extend(["-pkeyopt", opt]);
    }
    args.extend(["-out", "oracle-sig.bin"]);
    run_ok(oracle, dir, &args);
    read(&dir.join("oracle-sig.bin"))
}

/// Whether the oracle loads the DER private key `der`.
fn oracle_loads(oracle: &Oracle, dir: &Path, der: &[u8]) -> bool {
    write(&dir.join("candidate.der"), der);
    let args = ["pkey", "-inform", "DER", "-in", "candidate.der", "-noout"];
    run(oracle, dir, &args).status.success()
}

/// A scratch directory for one oracle and parameter set.
fn scratch(oracle: &Oracle, set: ParameterSet) -> PathBuf {
    let release = format!(
        "{}.{}.{}",
        oracle.release.0, oracle.release.1, oracle.release.2
    );
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("ml_dsa_oracle")
        .join(release)
        .join(set.name());
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

/// Checks one oracle live; returns how many comparisons it made.
fn check_oracle(oracle: &Oracle, set: ParameterSet) -> usize {
    let dir = scratch(oracle, set);
    let message: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
    let mu: [u8; 64] = core::array::from_fn(|i| (0xff - i) as u8);
    let context: Vec<u8> = (0..=254u8).rev().collect();
    write(&dir.join("msg.bin"), &message);
    write(&dir.join("mu.bin"), &mu);
    let hexcontext = format!("hexcontext-string:{}", to_hex(&context));
    let entropy = format!("hextest-entropy:{}", to_hex(&LIVE_ENTROPY));

    // Key generation from the same seed.
    let seed = format!("hexseed:{}", to_hex(&LIVE_SEED));
    let name = set.name();
    run_ok(
        oracle,
        &dir,
        &[
            "genpkey",
            "-algorithm",
            name,
            "-pkeyopt",
            &seed,
            "-out",
            "priv.pem",
        ],
    );
    run_ok(
        oracle,
        &dir,
        &["pkey", "-in", "priv.pem", "-pubout", "-out", "pub.pem"],
    );
    run_ok(
        oracle,
        &dir,
        &[
            "pkey", "-in", "priv.pem", "-pubout", "-outform", "DER", "-out", "pub.der",
        ],
    );
    run_ok(
        oracle,
        &dir,
        &[
            "pkey", "-in", "priv.pem", "-outform", "DER", "-out", "priv.der",
        ],
    );
    let key = SigningKey::from_seed(set, &LIVE_SEED);
    let public = key.verifying_key();
    let oracle_pk = read(&dir.join("pub.der"));
    assert_eq!(
        public.as_bytes(),
        tail(&oracle_pk, set.public_key_len()),
        "pk"
    );
    let expanded = key.to_expanded();
    let oracle_sk = read(&dir.join("priv.der"));
    assert_eq!(expanded[..], *tail(&oracle_sk, set.private_key_len()), "sk");
    let mut checked = 2;

    // The oracle's reproducible signatures, byte for byte.
    let ctx_opt = "context-string:oxi-ssl oracle";
    let cases = [
        (
            "msg.bin",
            vec!["deterministic:1"],
            key.sign_deterministic(&message, b""),
        ),
        (
            "msg.bin",
            vec!["deterministic:1", ctx_opt],
            key.sign_deterministic(&message, b"oxi-ssl oracle"),
        ),
        (
            "msg.bin",
            vec![entropy.as_str(), hexcontext.as_str()],
            key.sign(&message, &context, &mut FixedRng(Some(LIVE_ENTROPY))),
        ),
        (
            "msg.bin",
            vec!["deterministic:1", "message-encoding:0"],
            key.sign_internal(&message, &[0; 32]),
        ),
        (
            "mu.bin",
            vec![entropy.as_str(), "mu:1"],
            key.sign_mu(&mu, &LIVE_ENTROPY),
        ),
    ];
    for (input, opts, ours) in cases {
        let ours = ours.unwrap_or_else(|err| panic!("{opts:?}: {err}"));
        let theirs = oracle_signs(oracle, &dir, input, &opts);
        assert_eq!(
            to_hex(&theirs),
            to_hex(&ours),
            "{} {opts:?}",
            oracle.version
        );
        checked += 1;
    }

    // Hedged signatures made here verify in the oracle, and the oracle's
    // own hedged signature verifies here.
    let rng = &mut SystemRng;
    let plain = key.sign(&message, b"", rng).expect("signs");
    let with_context = key.sign(&message, &context, rng).expect("signs");
    let mut rnd = [0u8; 32];
    rng.fill_bytes(&mut rnd).expect("random rnd");
    let over_mu = key.sign_mu(&mu, &rnd).expect("signs");
    let mut changed = plain.clone();
    changed[set.signature_len() / 2] ^= 1;
    let verdicts = [
        oracle_verifies(oracle, &dir, "msg.bin", &plain, &[]),
        oracle_verifies(oracle, &dir, "msg.bin", &with_context, &[&hexcontext]),
        !oracle_verifies(oracle, &dir, "msg.bin", &with_context, &[]),
        oracle_verifies(oracle, &dir, "mu.bin", &over_mu, &["mu:1"]),
        !oracle_verifies(oracle, &dir, "msg.bin", &changed, &[]),
    ];
    assert_eq!(verdicts, [true; 5], "{}", oracle.version);
    checked += verdicts.len();
    let theirs = oracle_signs(oracle, &dir, "msg.bin", &[&hexcontext]);
    assert_eq!(public.verify(&message, &context, &theirs), Ok(()));
    checked += 1;

    // An expanded key with an inconsistent tr or t0, or a corrupt s1, is
    // refused by both sides; one with a different K is accepted by both.
    let fixture = vectors_dir()
        .join("oracle/4.1.1/keys")
        .join(name)
        .join("priv-bare-priv.der");
    let fixture = read(&fixture);
    let header = &fixture[..fixture.len() - set.private_key_len()];
    let regions = [("K", 40, true), ("tr", 100, false), ("s1", 200, false)];
    let t0 = set.private_key_len() - 100;
    for (part, offset, accepted) in regions.into_iter().chain([("t0", t0, false)]) {
        let mut sk = expanded.to_vec();
        sk[offset] ^= 1;
        let ours = SigningKey::from_expanded(set, &sk).is_ok();
        let der = [header, &sk].concat();
        let theirs = oracle_loads(oracle, &dir, &der);
        assert_eq!(
            (ours, theirs),
            (accepted, accepted),
            "{} {part}",
            oracle.version
        );
        checked += 1;
    }
    // A consistent key whose s2 changed: both sides load it while the new
    // coefficient is within [−η, η], and both refuse it at η − (2^bits − 1),
    // the lowest value the packing holds.
    let (_, _, eta, bits) = shape(set);
    assert!((1 << bits) - 1 > 2 * eta);
    let pk = public.as_bytes();
    let changes = [
        (
            "s2 in range",
            with_s2(set, &expanded, pk, |old| if old == 0 { 1 } else { old - 1 }),
            true,
        ),
        (
            "s2 out of range",
            with_s2(set, &expanded, pk, |_| (1 << bits) - 1),
            false,
        ),
    ];
    for (part, sk, accepted) in changes {
        let ours = SigningKey::from_expanded(set, &sk).is_ok();
        let theirs = oracle_loads(oracle, &dir, &[header, &sk].concat());
        assert_eq!(
            (ours, theirs),
            (accepted, accepted),
            "{} {part}",
            oracle.version
        );
        checked += 1;
    }
    let unchanged = [header, &expanded[..]].concat();
    assert!(oracle_loads(oracle, &dir, &unchanged), "{}", oracle.version);
    checked
}

/// Comparisons per oracle: the two keys, five signatures, six verdicts,
/// and six expanded keys.
const PER_ORACLE: usize = 2 + 5 + 6 + 6;

/// Checks every oracle live; returns the number of comparisons.
fn live(set: ParameterSet) -> usize {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return 0;
    }
    let mut checked = 0;
    for oracle in &oracles {
        if !oracle.at_least(3, 5) {
            eprintln!("SKIP: {} has no ML-DSA", oracle.version);
            continue;
        }
        let count = check_oracle(oracle, set);
        assert_eq!(count, PER_ORACLE, "{}", oracle.version);
        checked += count;
    }
    checked
}

macro_rules! per_set {
    ($set:expr, $fixtures:ident, $live:ident) => {
        #[test]
        fn $fixtures() {
            let checked: usize = FIXTURE_VERSIONS
                .iter()
                .map(|version| check_fixtures($set, version))
                .sum();
            assert_eq!(checked, 14);
        }

        #[test]
        fn $live() {
            let checked = live($set);
            let usable = oracles().iter().filter(|o| o.at_least(3, 5)).count();
            assert_eq!(checked, PER_ORACLE * usable);
        }
    };
}

per_set!(ParameterSet::MlDsa44, fixtures_ml_dsa_44, oracle_ml_dsa_44);
per_set!(ParameterSet::MlDsa65, fixtures_ml_dsa_65, oracle_ml_dsa_65);
per_set!(ParameterSet::MlDsa87, fixtures_ml_dsa_87, oracle_ml_dsa_87);
