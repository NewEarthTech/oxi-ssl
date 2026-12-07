//! SLH-DSA against OpenSSL, in all twelve parameter sets: the committed
//! oracle fixtures, and the live `openssl` oracles when there are any.
//!
//! The fixtures under `vectors/oracle/<version>/keys/SLH-DSA-*` hold the key
//! `openssl genpkey -pkeyopt hexseed:` makes from the seed 00 01 02 .. and
//! its deterministic signature of `inputs/msg.txt` (`MANIFEST.tsv` lists the
//! commands). `SigningKey::from_seeds` must make the same key, and
//! `sign_deterministic` the same signature, byte for byte.
//!
//! The live tests give every oracle in `OXI_SSL_ORACLES` another seed, a
//! 1000-byte message and the longest context string, 255 bytes, and compare
//! byte for byte: `genpkey` with `from_seeds`; `pkey -pubout` with
//! `verifying_key`; `pkeyutl -sign` with `deterministic:1`, with
//! `test-entropy` and with `message-encoding:0` against
//! `sign_deterministic`, `sign` drawing the same randomness, and
//! `sign_internal`. The oracle's command line has no HashSLH-DSA, so its
//! `message-encoding:0` signature of the pre-hash message, built here as
//! FIPS 205 Algorithm 23 builds it from the digest `openssl dgst` computes,
//! must equal `sign_prehash_deterministic`. Each side's hedged signature
//! must verify on the other side, and fail there with one byte flipped.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkey::slh_dsa::{Error, ParameterSet, SigningKey, VerifyingKey};
use oxi_ssl::rand::{Error as RandError, Rng, SystemRng};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::vectors_dir;
use oxi_ssl_conformance::{Oracle, hex, oracles, to_hex};

/// The oracle releases with committed fixtures.
const VERSIONS: [&str; 2] = ["3.5.10", "4.1.1"];

/// The DER encoding of the hash OIDs under 2.16.840.1.101.3.4.2, the
/// `OID` of FIPS 205 Algorithm 23, less its last arc.
const HASH_OID: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];

/// The DER encoding of the SLH-DSA OIDs under 2.16.840.1.101.3.4.3, less
/// their last arc.
const SLH_DSA_OID: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

fn oracle_dir() -> PathBuf {
    vectors_dir().join("oracle")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The seed split into SK.seed, SK.prf and PK.seed.
fn split_seed(set: ParameterSet, seed: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let n = set.n();
    assert_eq!(seed.len(), 3 * n, "{}: seed length", set.name());
    let (sk_seed, rest) = seed.split_at(n);
    let (sk_prf, pk_seed) = rest.split_at(n);
    (sk_seed, sk_prf, pk_seed)
}

fn key_from(set: ParameterSet, seed: &[u8]) -> SigningKey {
    let (sk_seed, sk_prf, pk_seed) = split_seed(set, seed);
    SigningKey::from_seeds(set, sk_seed, sk_prf, pk_seed)
        .unwrap_or_else(|err| panic!("{}: {err}", set.name()))
}

/// The set a PKCS#8 or SPKI encoding names by its algorithm OID.
fn named_set(der: &[u8]) -> Option<ParameterSet> {
    let at = der
        .windows(SLH_DSA_OID.len())
        .position(|window| window == SLH_DSA_OID)?;
    let arc = der.get(at + SLH_DSA_OID.len())?;
    ParameterSet::from_name(&format!("2.16.840.1.101.3.4.3.{arc}"))
}

/// The bytes before the raw key in a PKCS#8 or SPKI encoding whose last
/// `raw_len` bytes are the raw key.
fn header(der: &[u8], raw_len: usize) -> &[u8] {
    der.split_at(der.len() - raw_len).0
}

/// The fixture versions on disk, which must be exactly [`VERSIONS`].
fn versions() -> Vec<String> {
    let dir = oracle_dir();
    let mut versions: Vec<String> = fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .filter_map(|entry| {
            let entry = entry.ok()?;
            entry
                .file_type()
                .ok()?
                .is_dir()
                .then(|| entry.file_name().to_string_lossy().into_owned())
        })
        .collect();
    versions.sort();
    assert_eq!(
        versions,
        VERSIONS,
        "fixture versions under {}",
        dir.display()
    );
    versions
}

/// Checks one set against the fixtures of every oracle version: the key from
/// the seed, the OID in both encodings, and the deterministic signature.
fn fixtures(set: ParameterSet) {
    let mut signed: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut checked = 0;
    for version in versions() {
        let root = oracle_dir().join(&version);
        let keys = root.join("keys").join(set.name());
        let tag = format!("{version} {}", set.name());
        let seed_text =
            fs::read_to_string(keys.join("seed.hex")).unwrap_or_else(|err| panic!("{tag}: {err}"));
        let seed = hex(seed_text.trim()).unwrap_or_else(|| panic!("{tag}: seed.hex is not hex"));
        let counting: Vec<u8> = (0u8..).take(3 * set.n()).collect();
        assert_eq!(seed, counting, "{tag}: seed.hex counts up from 00");
        let key = key_from(set, &seed);

        let private = read(&keys.join("priv.der"));
        let public = read(&keys.join("pub.der"));
        assert!(
            private.ends_with(&key.to_bytes()),
            "{tag}: private key from the seed"
        );
        assert!(
            public.ends_with(key.verifying_key().as_bytes()),
            "{tag}: public key from the seed"
        );
        assert_eq!(named_set(&private), Some(set), "{tag}: OID in priv.der");
        assert_eq!(named_set(&public), Some(set), "{tag}: OID in pub.der");
        let raw_public = header(&public, set.public_key_len()).len()..;
        let verifying_key = VerifyingKey::from_bytes(set, &public[raw_public])
            .unwrap_or_else(|err| panic!("{tag}: {err}"));
        assert_eq!(verifying_key, key.verifying_key(), "{tag}");

        let message = read(&root.join("inputs").join("msg.txt"));
        let expected = read(&keys.join("sig-det.bin"));
        let (signed_message, signature) = signed.get_or_insert_with(|| {
            let signature = key
                .sign_deterministic(&message, b"")
                .unwrap_or_else(|err| panic!("{tag}: {err}"));
            (message.clone(), signature)
        });
        assert_eq!(
            *signed_message, message,
            "{tag}: msg.txt differs between versions"
        );
        assert_eq!(
            expected.len(),
            set.signature_len(),
            "{tag}: sig-det.bin length"
        );
        assert!(
            *signature == expected,
            "{tag}: deterministic signature differs from sig-det.bin"
        );
        verifying_key
            .verify(&message, b"", &expected)
            .unwrap_or_else(|err| panic!("{tag}: {err}"));
        checked += 1;
    }
    assert_eq!(
        checked,
        VERSIONS.len(),
        "{}: fixture versions checked",
        set.name()
    );
}

/// An `Rng` that hands out the given bytes, then fails.
struct Fixed(Vec<u8>);

impl Rng for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        if dest.len() > self.0.len() {
            return Err(RandError::EntropyUnavailable);
        }
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

/// A HashSLH-DSA pre-hash function: its `openssl dgst` name, the last arc
/// of its OID under 2.16.840.1.101.3.4.2 (FIPS 205 section 10.2.2), and for
/// a XOF the output length Algorithm 23 takes, which `dgst` needs as
/// `-xoflen`.
struct Prehash {
    dgst: &'static str,
    hash: Algorithm,
    arc: u8,
    xoflen: Option<&'static str>,
}

const fn prehash(dgst: &'static str, hash: Algorithm, arc: u8) -> Prehash {
    Prehash {
        dgst,
        hash,
        arc,
        xoflen: None,
    }
}

const PREHASH: [Prehash; 12] = [
    prehash("sha256", Algorithm::Sha256, 0x01),
    prehash("sha384", Algorithm::Sha384, 0x02),
    prehash("sha512", Algorithm::Sha512, 0x03),
    prehash("sha224", Algorithm::Sha224, 0x04),
    prehash("sha512-224", Algorithm::Sha512_224, 0x05),
    prehash("sha512-256", Algorithm::Sha512_256, 0x06),
    prehash("sha3-224", Algorithm::Sha3_224, 0x07),
    prehash("sha3-256", Algorithm::Sha3_256, 0x08),
    prehash("sha3-384", Algorithm::Sha3_384, 0x09),
    prehash("sha3-512", Algorithm::Sha3_512, 0x0a),
    Prehash {
        xoflen: Some("32"),
        ..prehash("shake128", Algorithm::Shake128, 0x0b)
    },
    Prehash {
        xoflen: Some("64"),
        ..prehash("shake256", Algorithm::Shake256, 0x0c)
    },
];

/// The pre-hash function each set's live test uses. The twelve sets cover
/// six of the functions; `prehash_matches_every_oracle` covers all twelve.
fn prehash_of(set: ParameterSet) -> &'static Prehash {
    let sha2 = set.name().starts_with("SLH-DSA-SHA2-");
    let dgst = match (sha2, set.n()) {
        (true, 16) => "sha256",
        (true, 24) => "sha384",
        (true, _) => "sha512",
        (false, 16) => "shake128",
        (false, 24) => "sha3-384",
        (false, _) => "shake256",
    };
    PREHASH
        .iter()
        .find(|prehash| prehash.dgst == dgst)
        .unwrap_or_else(|| panic!("no pre-hash function {dgst}"))
}

/// One oracle's working directory for one test.
struct Work<'o> {
    oracle: &'o Oracle,
    dir: PathBuf,
    tag: String,
}

impl<'o> Work<'o> {
    fn new(oracle: &'o Oracle, name: &str) -> Self {
        let release = format!(
            "{}.{}.{}",
            oracle.release.0, oracle.release.1, oracle.release.2
        );
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("slh_dsa_oracle")
            .join(&release)
            .join(name);
        fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
        Self {
            oracle,
            dir,
            tag: format!("{release} {name}"),
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        let path = self.dir.join(name);
        fs::write(&path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    }

    fn read(&self, name: &str) -> Vec<u8> {
        read(&self.dir.join(name))
    }

    fn output(&self, args: &[&str]) -> Output {
        self.oracle
            .command()
            .env("OPENSSL_CONF", "/dev/null")
            .current_dir(&self.dir)
            .args(args)
            .output_in_time()
            .unwrap_or_else(|err| panic!("{}: {}: {err}", self.tag, self.oracle.path.display()))
    }

    /// Runs the oracle and returns its standard output, failing the test
    /// when it fails.
    fn run(&self, args: &[&str]) -> Vec<u8> {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "{}: openssl {} failed: {}",
            self.tag,
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        output.stdout
    }

    /// Writes the oracle's key from `seed` to `priv.der` and returns it.
    fn genpkey(&self, set: ParameterSet, seed: &[u8]) -> Vec<u8> {
        let seed_option = format!("hexseed:{}", to_hex(seed));
        self.run(&[
            "genpkey",
            "-algorithm",
            set.name(),
            "-pkeyopt",
            &seed_option,
            "-outform",
            "DER",
            "-out",
            "priv.der",
        ]);
        self.read("priv.der")
    }

    /// The oracle's signature of the file `input` with `priv.der`.
    fn sign(&self, input: &str, options: &[&str]) -> Vec<u8> {
        let mut args = vec![
            "pkeyutl", "-sign", "-inkey", "priv.der", "-keyform", "DER", "-in", input, "-out",
            "sig.bin",
        ];
        args.extend(options);
        self.run(&args);
        self.read("sig.bin")
    }

    /// The oracle's deterministic HashSLH-DSA signature of `msg.bin` with
    /// `priv.der`. The command line has no HashSLH-DSA, so M′ = 1 ‖ len(ctx)
    /// ‖ ctx ‖ OID ‖ PH(M) is built here as FIPS 205 Algorithm 23 builds it,
    /// from the digest `openssl dgst` computes, and signed as is with
    /// `message-encoding:0`.
    fn sign_prehash(&self, prehash: &Prehash, context: &[u8]) -> Vec<u8> {
        let option = format!("-{}", prehash.dgst);
        let mut dgst = vec!["dgst", option.as_str()];
        if let Some(len) = prehash.xoflen {
            dgst.extend(["-xoflen", len]);
        }
        dgst.extend(["-binary", "msg.bin"]);
        let digest = self.run(&dgst);
        let context_len = u8::try_from(context.len()).unwrap_or_else(|err| panic!("{err}"));
        let encoded = [
            &[1, context_len],
            context,
            &HASH_OID,
            &[prehash.arc],
            &digest[..],
        ]
        .concat();
        self.write("prehashed.bin", &encoded);
        self.sign(
            "prehashed.bin",
            &[
                "-pkeyopt",
                "deterministic:1",
                "-pkeyopt",
                "message-encoding:0",
            ],
        )
    }

    /// Whether the oracle verifies `signature` of `msg.bin` under `pub.der`.
    /// A rejection must be the oracle's verification failure, not a usage
    /// error.
    fn verifies(&self, signature: &[u8], options: &[&str]) -> bool {
        self.write("theirs.sig", signature);
        let mut args = vec![
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            "pub.der",
            "-keyform",
            "DER",
            "-in",
            "msg.bin",
            "-sigfile",
            "theirs.sig",
        ];
        args.extend(options);
        let output = self.output(&args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() {
            assert!(
                stdout.contains("Signature Verified Successfully"),
                "{}: {stdout}",
                self.tag
            );
            true
        } else {
            assert!(
                stdout.contains("Signature Verification Failure"),
                "{}: {stdout}",
                self.tag
            );
            false
        }
    }
}

/// `bytes` with one bit flipped in the middle.
fn flipped(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x01;
    bytes
}

/// What one set signs, by each signing function of the API, for the live
/// tests.
struct Signed {
    deterministic: Vec<u8>,
    entropy: Vec<u8>,
    internal: Vec<u8>,
    prehashed: Vec<u8>,
    hedged: Vec<u8>,
}

fn live(set: ParameterSet) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!(
            "SKIP: {}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH",
            set.name()
        );
        return;
    }
    let n = set.n();
    let seed: Vec<u8> = (0u8..=255).rev().take(3 * n).collect();
    let key = key_from(set, &seed);
    let verifying_key = key.verifying_key();
    let message: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
    let context: Vec<u8> = (0u8..=254).collect();
    let addrnd: Vec<u8> = (0x80u8..).take(n).collect();
    let prehash = prehash_of(set);
    let hash = prehash.hash;
    let fail = |err: Error| -> Vec<u8> { panic!("{}: {err}", set.name()) };
    let ours = Signed {
        deterministic: key
            .sign_deterministic(&message, &context)
            .unwrap_or_else(fail),
        entropy: key
            .sign(&message, &context, &mut Fixed(addrnd.clone()))
            .unwrap_or_else(fail),
        internal: key.sign_internal(&message, None).unwrap_or_else(fail),
        prehashed: key
            .sign_prehash_deterministic(&message, &context, hash)
            .unwrap_or_else(fail),
        hedged: key
            .sign(&message, &context, &mut SystemRng)
            .unwrap_or_else(fail),
    };
    assert!(
        ours.hedged != ours.deterministic,
        "{}: hedged signing used no randomness",
        set.name()
    );

    let context_option = format!("hexcontext-string:{}", to_hex(&context));
    let entropy_option = format!("hextest-entropy:{}", to_hex(&addrnd));
    let mut checked = 0;
    for oracle in &oracles {
        let work = Work::new(oracle, set.name());
        let tag = &work.tag;
        work.write("msg.bin", &message);

        let private = work.genpkey(set, &seed);
        assert!(
            private.ends_with(&key.to_bytes()),
            "{tag}: genpkey from the seed"
        );
        assert_eq!(
            named_set(&private),
            Some(set),
            "{tag}: OID in genpkey's key"
        );
        work.run(&[
            "pkey", "-inform", "DER", "-in", "priv.der", "-pubout", "-outform", "DER", "-out",
            "pub.der",
        ]);
        assert!(
            work.read("pub.der").ends_with(verifying_key.as_bytes()),
            "{tag}: pkey -pubout"
        );

        let deterministic = work.sign(
            "msg.bin",
            &["-pkeyopt", "deterministic:1", "-pkeyopt", &context_option],
        );
        assert!(
            deterministic == ours.deterministic,
            "{tag}: deterministic:1 differs from sign_deterministic"
        );
        let entropy = work.sign(
            "msg.bin",
            &["-pkeyopt", &entropy_option, "-pkeyopt", &context_option],
        );
        assert!(
            entropy == ours.entropy,
            "{tag}: test-entropy differs from sign"
        );
        let internal = work.sign(
            "msg.bin",
            &[
                "-pkeyopt",
                "deterministic:1",
                "-pkeyopt",
                "message-encoding:0",
            ],
        );
        assert!(
            internal == ours.internal,
            "{tag}: message-encoding:0 differs from sign_internal"
        );

        let prehashed = work.sign_prehash(prehash, &context);
        assert!(
            prehashed == ours.prehashed,
            "{tag}: pre-hash signature differs from sign_prehash_deterministic"
        );
        verifying_key
            .verify_prehash(&message, &context, hash, &prehashed)
            .unwrap_or_else(|err| panic!("{tag}: {err}"));

        let theirs = work.sign("msg.bin", &["-pkeyopt", &context_option]);
        assert!(
            theirs != deterministic,
            "{tag}: the oracle's hedged signature is its deterministic one"
        );
        verifying_key
            .verify(&message, &context, &theirs)
            .unwrap_or_else(|err| panic!("{tag}: {err}"));
        assert!(
            verifying_key
                .verify(&message, &context, &flipped(&theirs))
                .is_err(),
            "{tag}: flipped oracle signature verified"
        );
        assert!(
            work.verifies(&ours.hedged, &["-pkeyopt", &context_option]),
            "{tag}: oracle rejected sign"
        );
        assert!(
            !work.verifies(&flipped(&ours.hedged), &["-pkeyopt", &context_option]),
            "{tag}: oracle accepted a flipped signature"
        );
        assert!(
            !work.verifies(&ours.hedged, &[]),
            "{tag}: oracle accepted the signature without its context"
        );
        checked += 1;
    }
    assert_eq!(checked, oracles.len(), "{}: oracles checked", set.name());
    println!(
        "{}: {checked} oracles agree on keygen, 4 signing modes and both-way verification",
        set.name()
    );
}

macro_rules! per_set {
    ($($fixtures:ident, $live:ident: $set:ident;)*) => {$(
        #[test]
        fn $fixtures() {
            fixtures(ParameterSet::$set);
        }

        #[test]
        fn $live() {
            live(ParameterSet::$set);
        }
    )*};
}

per_set! {
    sha2_128s_matches_the_fixtures, sha2_128s_matches_every_oracle: Sha2_128s;
    sha2_128f_matches_the_fixtures, sha2_128f_matches_every_oracle: Sha2_128f;
    sha2_192s_matches_the_fixtures, sha2_192s_matches_every_oracle: Sha2_192s;
    sha2_192f_matches_the_fixtures, sha2_192f_matches_every_oracle: Sha2_192f;
    sha2_256s_matches_the_fixtures, sha2_256s_matches_every_oracle: Sha2_256s;
    sha2_256f_matches_the_fixtures, sha2_256f_matches_every_oracle: Sha2_256f;
    shake_128s_matches_the_fixtures, shake_128s_matches_every_oracle: Shake128s;
    shake_128f_matches_the_fixtures, shake_128f_matches_every_oracle: Shake128f;
    shake_192s_matches_the_fixtures, shake_192s_matches_every_oracle: Shake192s;
    shake_192f_matches_the_fixtures, shake_192f_matches_every_oracle: Shake192f;
    shake_256s_matches_the_fixtures, shake_256s_matches_every_oracle: Shake256s;
    shake_256f_matches_the_fixtures, shake_256f_matches_every_oracle: Shake256f;
}

/// The context of the committed HashSLH-DSA fixtures.
const FIXTURE_CONTEXT: &[u8] = b"oxi-ssl";

/// The fixtures under `keys/SLH-DSA-SHAKE-128f/` hold, for every pre-hash
/// function, the M′ the oracle signed (`prehash-<dgst>.bin`) and its
/// deterministic signature (`sig-prehash-<dgst>.bin`) of `inputs/msg.txt`
/// with the context "oxi-ssl". `sign_prehash_deterministic` must give each
/// signature byte for byte, and `verify_prehash` accept it.
#[test]
fn shake_128f_prehash_matches_the_fixtures_for_every_hash_function() {
    let set = ParameterSet::Shake128f;
    let mut checked = 0;
    for version in versions() {
        let root = oracle_dir().join(&version);
        let keys = root.join("keys").join(set.name());
        let seed_text = fs::read_to_string(keys.join("seed.hex"))
            .unwrap_or_else(|err| panic!("{version}: {err}"));
        let seed = hex(seed_text.trim()).unwrap_or_else(|| panic!("{version}: seed.hex"));
        let key = key_from(set, &seed);
        let verifying_key = key.verifying_key();
        let message = read(&root.join("inputs").join("msg.txt"));
        for prehash in &PREHASH {
            let tag = format!("{version} {}", prehash.dgst);
            let encoded = read(&keys.join(format!("prehash-{}.bin", prehash.dgst)));
            let expected = read(&keys.join(format!("sig-prehash-{}.bin", prehash.dgst)));
            let header = [&[1, 7][..], FIXTURE_CONTEXT, &HASH_OID, &[prehash.arc]].concat();
            assert!(encoded.starts_with(&header), "{tag}: M′ header");
            let ours = key
                .sign_prehash_deterministic(&message, FIXTURE_CONTEXT, prehash.hash)
                .unwrap_or_else(|err| panic!("{tag}: {err}"));
            assert!(
                ours == expected,
                "{tag}: sign_prehash_deterministic differs from sig-prehash-{}.bin",
                prehash.dgst
            );
            verifying_key
                .verify_internal(&encoded, &expected)
                .unwrap_or_else(|err| panic!("{tag}: M′ is not what the oracle signed: {err}"));
            verifying_key
                .verify_prehash(&message, FIXTURE_CONTEXT, prehash.hash, &expected)
                .unwrap_or_else(|err| panic!("{tag}: {err}"));
            checked += 1;
        }
    }
    assert_eq!(checked, 12 * VERSIONS.len(), "pre-hash fixtures checked");
}

/// Every pre-hash function against every live oracle, on one SHA2 and one
/// SHAKE set, with a 1000-byte message and a 255-byte context: the oracle's
/// signature of M′ must equal `sign_prehash_deterministic` and verify under
/// `verify_prehash`.
fn prehash_matches_every_oracle(set: ParameterSet) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!(
            "SKIP: {} pre-hash: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH",
            set.name()
        );
        return;
    }
    let seed: Vec<u8> = (0u8..=255).rev().take(3 * set.n()).collect();
    let key = key_from(set, &seed);
    let verifying_key = key.verifying_key();
    let message: Vec<u8> = (0u8..=255).cycle().take(1000).collect();
    let context: Vec<u8> = (0u8..=254).collect();
    let mut checked = 0;
    for oracle in &oracles {
        let work = Work::new(oracle, &format!("{}-prehash", set.name()));
        work.write("msg.bin", &message);
        let private = work.genpkey(set, &seed);
        assert!(
            private.ends_with(&key.to_bytes()),
            "{}: genpkey from the seed",
            work.tag
        );
        for prehash in &PREHASH {
            let tag = format!("{} {}", work.tag, prehash.dgst);
            let theirs = work.sign_prehash(prehash, &context);
            let ours = key
                .sign_prehash_deterministic(&message, &context, prehash.hash)
                .unwrap_or_else(|err| panic!("{tag}: {err}"));
            assert!(
                theirs == ours,
                "{tag}: pre-hash signature differs from sign_prehash_deterministic"
            );
            verifying_key
                .verify_prehash(&message, &context, prehash.hash, &theirs)
                .unwrap_or_else(|err| panic!("{tag}: {err}"));
            checked += 1;
        }
    }
    assert_eq!(checked, 12 * oracles.len(), "{}: pre-hash", set.name());
    println!(
        "{}: {} oracles agree on all 12 pre-hash functions",
        set.name(),
        oracles.len()
    );
}

#[test]
fn sha2_128f_prehash_matches_every_oracle_for_every_hash_function() {
    prehash_matches_every_oracle(ParameterSet::Sha2_128f);
}

#[test]
fn shake_128f_prehash_matches_every_oracle_for_every_hash_function() {
    prehash_matches_every_oracle(ParameterSet::Shake128f);
}

/// Every SLH-DSA line of every oracle's `list -signature-algorithms` names
/// its OID, its alias and its name, and `from_name` takes each to the same
/// set, the one with that name.
#[test]
fn from_name_takes_every_oracle_identifier() {
    for version in versions() {
        let path = oracle_dir()
            .join(&version)
            .join("list")
            .join("signature-algorithms.txt");
        let text = String::from_utf8(read(&path))
            .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let mut seen = Vec::new();
        for line in text.lines().filter(|line| line.contains("SLH-DSA")) {
            let ids: Vec<&str> = line
                .trim()
                .trim_end_matches(" @ default")
                .trim_matches(|c| c == '{' || c == '}' || c == ' ')
                .split(", ")
                .collect();
            let [oid, alias, name] = ids[..] else {
                panic!("{version}: unexpected line {line:?}");
            };
            let set = ParameterSet::from_name(name).unwrap_or_else(|| panic!("{version}: {name}"));
            assert_eq!(set.name(), name, "{version}");
            assert_eq!(ParameterSet::from_name(oid), Some(set), "{version}: {oid}");
            assert_eq!(
                ParameterSet::from_name(alias),
                Some(set),
                "{version}: {alias}"
            );
            assert!(!seen.contains(&set), "{version}: {name} listed twice");
            seen.push(set);
        }
        assert_eq!(seen.len(), 12, "{version}: SLH-DSA sets listed");
    }
}

/// A private key whose PK.root does not match its seeds: the oracle loads it
/// and signs with it, and only `pkey -check` reports it, while `from_bytes`
/// refuses it. The oracle's signature then fails under the true public key.
#[test]
fn a_private_key_with_a_wrong_root_is_refused_where_the_oracle_signs_with_it() {
    let set = ParameterSet::Shake128f;
    let keys = oracle_dir().join(VERSIONS[1]).join("keys").join(set.name());
    let private = read(&keys.join("priv.der"));
    let raw_start = header(&private, set.private_key_len()).len();
    // PK.root is the last n bytes.
    let mut bad = private.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(matches!(
        SigningKey::from_bytes(set, &bad[raw_start..]),
        Err(Error::RootMismatch)
    ));
    let good =
        SigningKey::from_bytes(set, &private[raw_start..]).unwrap_or_else(|err| panic!("{err}"));
    let verifying_key = good.verifying_key();

    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!(
            "SKIP: wrong PK.root: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH"
        );
        return;
    }
    let message = read(
        &oracle_dir()
            .join(VERSIONS[1])
            .join("inputs")
            .join("msg.txt"),
    );
    for oracle in &oracles {
        let work = Work::new(oracle, "wrong-root");
        let tag = &work.tag;
        work.write("good.der", &private);
        work.write("priv.der", &bad);
        work.write("msg.bin", &message);
        work.run(&[
            "pkey", "-check", "-inform", "DER", "-in", "good.der", "-noout",
        ]);
        let check = work.output(&[
            "pkey", "-check", "-inform", "DER", "-in", "priv.der", "-noout",
        ]);
        assert!(
            !check.status.success(),
            "{tag}: pkey -check passed a wrong PK.root"
        );
        let signature = work.sign("msg.bin", &["-pkeyopt", "deterministic:1"]);
        assert_eq!(signature.len(), set.signature_len(), "{tag}");
        assert!(
            verifying_key.verify(&message, b"", &signature).is_err(),
            "{tag}: signature under a wrong PK.root verified"
        );
    }
}
