//! Hostile PKCS #12 input.
//!
//! - No panic over every truncation and a run of random changes of every
//!   fixture of both oracles, and of two rewrites of each: one in the clear
//!   (no MAC, no encryption, keys in key bags), which a change reaches past
//!   the MAC, and one under one iteration per derivation, which reaches the
//!   decryption cheaply.
//! - Each bound of [`Limits`] refuses a file that passes it by one, before
//!   the work it bounds, and reads the file just inside it; the time each
//!   takes is printed and held to a generous ceiling.

#![forbid(unsafe_code)]

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use oxi_ssl::asn1::{ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::pkcs12::{
    self, BagValue, Encryption, EncryptionScheme, Error, Export, ExportOptions, KeyBag, Limits,
    MacAlgorithm, MacOptions, MacParameters, OtherBag, Pfx, SafeBag, SafeContents,
};
use oxi_ssl::pkcs::{EncryptOptions, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, PrivateKey};
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::vectors_dir;

fn root(version: &str) -> PathBuf {
    vectors_dir().join("oracle").join(version).join("pkcs12")
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Every fixture file with its password.
fn fixtures() -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for version in ["4.1.1", "3.5.10"] {
        let cases = String::from_utf8(read(&root(version).join("cases.tsv"))).expect("UTF-8");
        for line in cases.lines().skip(1) {
            let fields: Vec<&str> = line.split('\t').collect();
            out.push((root(version).join(fields[0]), hex(fields[1]).expect("hex")));
        }
    }
    out
}

/// A deterministic xorshift generator for the changes.
struct Changes(u64);

impl Changes {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// `input` with one to four bytes changed: flipped bits, a random value,
    /// or a byte removed or doubled.
    fn change(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        for _ in 0..1 + self.below(4) {
            if out.is_empty() {
                break;
            }
            let at = self.below(out.len());
            match self.below(4) {
                0 => out[at] ^= 1 << self.below(8),
                1 => out[at] = self.next() as u8,
                2 => {
                    out.remove(at);
                }
                _ => out.insert(at, out[at]),
            }
        }
        out
    }
}

/// Reads `input` the whole way, as `pkcs12 -nodes` would, with the limits
/// a fuzzed file deserves.
fn read_whole(input: &[u8], password: &[u8]) {
    let mut limits = Limits::default();
    limits.max_iterations = 4096;
    limits.max_total_iterations = 16_384;
    if let Ok(pfx) = Pfx::from_der(input, &limits) {
        let _ = pfx.decrypt_all(password);
        let _ = pfx.decrypt_with(Some(password));
    }
}

/// The file rewritten with `encryption` for every safe and key (`None`:
/// safes in the clear and keys in key bags) and `mac`.
fn rewritten(
    der: &[u8],
    password: &[u8],
    encryption: Option<&EncryptionScheme>,
    mac: Option<&MacParameters>,
) -> Option<Vec<u8>> {
    let pfx = Pfx::from_der(der, &Limits::default()).ok()?;
    let resolved = pfx.resolve_password(password).ok()?;
    let password = resolved.password();
    let mut safes = Vec::new();
    for safe in pfx.safes().ok()? {
        let mut contents = safe.contents(password).ok()?;
        let mut bags = Vec::new();
        for bag in contents.bags {
            let value = match bag.value {
                BagValue::ShroudedKey(key) => {
                    let key = pfx.decrypt_key(&key, password).ok()?;
                    match encryption {
                        Some(scheme) => BagValue::ShroudedKey(
                            pkcs12::ShroudedKeyBag::encrypt(&key, password, scheme).ok()?,
                        ),
                        None => BagValue::Key(key),
                    }
                }
                value => value,
            };
            bags.push(SafeBag {
                value,
                attributes: bag.attributes,
            });
        }
        contents.bags = bags;
        contents.encryption = encryption
            .filter(|_| contents.encryption.is_some())
            .cloned();
        safes.push(contents);
    }
    pkcs12::write(&safes, mac, password).ok()
}

fn one() -> NonZeroU32 {
    NonZeroU32::MIN
}

#[test]
fn no_panic_over_truncations_and_changes() {
    let light_scheme = EncryptionScheme::Pbes2(Pbes2Parameters {
        salt: vec![1; 16],
        iterations: one(),
        prf: Pbkdf2Prf::HMAC_SHA256,
        cipher: Pbes2Cipher::Aes128Cbc,
        iv: [2; 16],
    });
    let light_mac = MacParameters {
        algorithm: MacAlgorithm::Hmac(Algorithm::Sha256),
        salt: vec![3; 8],
        iterations: one(),
    };
    let mut changes = Changes(0x2545_f491_4f6c_dd1d);
    let (mut truncations, mut changed) = (0usize, 0usize);
    let start = Instant::now();
    for (path, password) in fixtures() {
        let der = read(&path);
        let mut inputs = vec![(der.clone(), 8)];
        if let Some(clear) = rewritten(&der, &password, None, None) {
            inputs.push((clear, 300));
        }
        if let Some(light) = rewritten(&der, &password, Some(&light_scheme), Some(&light_mac)) {
            inputs.push((light, 100));
        }
        for (input, rounds) in inputs {
            for len in 0..input.len() {
                read_whole(&input[..len], &password);
                truncations += 1;
            }
            for _ in 0..rounds {
                read_whole(&changes.change(&input), &password);
                changed += 1;
            }
        }
    }
    eprintln!(
        "pkcs12: no panic over {truncations} truncations and {changed} changed files in {:.1} s",
        start.elapsed().as_secs_f64()
    );
    assert!(truncations > 500_000 && changed > 50_000);
}

/// Runs `f` and returns its result and how long it took.
fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let out = f();
    (out, start.elapsed())
}

fn other_bags(count: usize) -> Vec<SafeBag> {
    (0..count)
        .map(|_| {
            SafeBag::new(BagValue::Other(OtherBag {
                bag_id: ObjectIdentifier::from_dotted("1.2.3"),
                value: vec![0x05, 0x00],
            }))
        })
        .collect()
}

fn nested(depth: usize) -> Vec<SafeBag> {
    let mut bags = other_bags(1);
    for _ in 0..depth {
        bags = vec![SafeBag::new(BagValue::SafeContents(bags))];
    }
    bags
}

fn clear(bags: Vec<SafeBag>) -> Vec<u8> {
    let safes = [SafeContents {
        encryption: None,
        bags,
    }];
    pkcs12::write(&safes, None, None).expect("writes")
}

/// Reads every safe once and counts the bags, nested ones in place of
/// their parents.
fn read_all(der: &[u8], limits: &Limits) -> Result<usize, Error> {
    Ok(Pfx::from_der(der, limits)?.decrypt_with(Some(b"pw"))?.len())
}

/// A file whose MAC (`mac_only`) or, with no MAC, safe and key ask for
/// `iterations`.
fn asking(iterations: u32, mac_only: bool) -> Vec<u8> {
    let key = PrivateKey::from(SigningKey::from_seed(&[1; 32]));
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let mut options = ExportOptions::openssl();
    let mut pbes2 = EncryptOptions::default();
    pbes2.iterations = NonZeroU32::new(iterations).expect("nonzero");
    if mac_only {
        options.key_encryption = None;
        options.cert_encryption = None;
    } else {
        options.key_encryption = Some(Encryption::Pbes2(pbes2));
        options.cert_encryption = Some(Encryption::Pbes2(pbes2));
    }
    options.mac = mac_only.then_some(MacOptions::Hmac {
        digest: Algorithm::Sha256,
        iterations: NonZeroU32::new(iterations).expect("nonzero"),
        salt_len: 8,
    });
    export
        .to_der(Some(b"pw"), &options, &mut SystemRng)
        .expect("writes")
}

/// `der` with every INTEGER that holds `from` holding `to`, inside OCTET
/// STRINGs that hold one SEQUENCE too, so that a file can ask for more
/// iterations than writing it would be worth running. What the MAC covers
/// changes too, so only a file without one keeps a valid MAC.
fn with_integer(der: &[u8], from: u64, to: u64) -> Vec<u8> {
    let mut reader = Reader::new(der);
    let mut writer = Writer::new();
    while let Ok(element) = reader.read_element() {
        let (tag, contents) = (element.tag(), element.contents());
        if tag == Tag::INTEGER
            && Reader::new(&encode_u64(from))
                .read_element()
                .is_ok_and(|from| from.contents() == contents)
        {
            writer.write(&to);
        } else if tag.is_constructed() {
            writer.element(tag, &with_integer(contents, from, to));
        } else if tag == Tag::OCTET_STRING && Reader::new(contents).read_sequence().is_ok() {
            writer.write(&OctetString::new(&with_integer(contents, from, to)));
        } else {
            writer.element(tag, contents);
        }
    }
    writer.into_vec()
}

fn encode_u64(value: u64) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write(&value);
    writer.into_vec()
}

/// A ceiling no bound's refusal comes near, even on a loaded machine.
const CEILING: Duration = Duration::from_secs(10);

#[test]
fn every_bound_holds_before_its_work() {
    let limits = Limits::default();

    let big = vec![0x30; limits.max_size + 1];
    let (result, took) = timed(|| Pfx::from_der(&big, &limits).map(|_| ()));
    assert_eq!(result, Err(Error::TooLarge));
    eprintln!("bound | size {} bytes | TooLarge | {took:?}", big.len());
    assert!(took < CEILING);

    let inside = clear(other_bags(limits.max_bags - 1));
    let (result, took) = timed(|| read_all(&inside, &limits));
    assert_eq!(result, Ok(limits.max_bags - 1));
    eprintln!(
        "bound | {} bags and one safe | read | {took:?}",
        limits.max_bags - 1
    );
    let over = clear(other_bags(limits.max_bags));
    let (result, took) = timed(|| read_all(&over, &limits));
    assert_eq!(result, Err(Error::TooManyBags));
    eprintln!(
        "bound | {} bags and one safe | TooManyBags | {took:?}",
        limits.max_bags
    );
    assert!(took < CEILING);

    // As many bags as fit in the size limit: all of them are rewritten as
    // DER, and reading stops at the bag limit.
    let most = clear(other_bags((limits.max_size - 64) / 17));
    assert!(most.len() <= limits.max_size, "{}", most.len());
    let (result, took) = timed(|| read_all(&most, &limits));
    assert_eq!(result, Err(Error::TooManyBags));
    eprintln!(
        "bound | {} bytes of bags | TooManyBags | {took:?}",
        most.len()
    );
    assert!(took < CEILING);

    let (result, took) = timed(|| read_all(&clear(nested(limits.max_nesting)), &limits));
    assert_eq!(result, Ok(1));
    eprintln!("bound | nesting {} | read | {took:?}", limits.max_nesting);
    let (result, took) = timed(|| read_all(&clear(nested(limits.max_nesting + 1)), &limits));
    assert_eq!(result, Err(Error::NestingTooDeep));
    eprintln!(
        "bound | nesting {} | NestingTooDeep | {took:?}",
        limits.max_nesting + 1
    );

    for (what, mac_only) in [("MAC", true), ("safe and key", false)] {
        let hostile = with_integer(&asking(2049, mac_only), 2049, i32::MAX as u64);
        let (result, took) = timed(|| {
            let pfx = Pfx::from_der(&hostile, &limits)?;
            pfx.decrypt_all(b"pw").map(|_| ())
        });
        assert_eq!(result, Err(Error::TooManyIterations), "{what}");
        eprintln!("bound | {what} at 2^31 - 1 iterations | TooManyIterations | {took:?}");
        assert!(took < Duration::from_secs(1), "{what}: {took:?}");
    }

    // Two derivations of 400,000 each pass the per-derivation limit and
    // pass a budget of 800,000 together at the second.
    let heavy = asking(400_000, false);
    let mut heavier = Limits::default();
    heavier.max_total_iterations = 799_999;
    let (result, took) = timed(|| {
        let pfx = Pfx::from_der(&heavy, &heavier)?;
        pfx.decrypt_all(b"pw").map(|_| ())
    });
    assert_eq!(result, Err(Error::WorkLimit));
    eprintln!(
        "bound | 400,000 + 400,000 iterations against a budget of 799,999 | WorkLimit | {took:?}"
    );
    assert!(took < CEILING);
    let (result, took) = timed(|| {
        let pfx = Pfx::from_der(&heavy, &limits)?;
        pfx.decrypt_all(b"pw").map(|(_, bags)| bags.len())
    });
    assert_eq!(result, Ok(2));
    eprintln!(
        "bound | 400,000 + 400,000 iterations against the default 1,000,000 | read | {took:?}"
    );
}

/// The longest a file can make the default limits run: two derivations at
/// 500,000 iterations each under the slowest PRF, PBKDF2 over HMAC-SHA3-224
/// (`pkcs12_robustness -- --ignored --nocapture`).
#[test]
#[ignore = "a measurement of several seconds"]
fn the_default_budget_at_its_slowest() {
    let key = PrivateKey::from(SigningKey::from_seed(&[1; 32]));
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&key));
    export.certificate = Some(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let mut pbes2 = EncryptOptions::default();
    pbes2.iterations = NonZeroU32::new(500_000).expect("nonzero");
    pbes2.prf = Pbkdf2Prf::new(Algorithm::Sha3_224).expect("a PRF");
    pbes2.cipher = Pbes2Cipher::Aes256Cbc;
    let mut options = ExportOptions::openssl();
    options.key_encryption = Some(Encryption::Pbes2(pbes2));
    options.cert_encryption = Some(Encryption::Pbes2(pbes2));
    options.mac = None;
    let der = export
        .to_der(Some(b"pw"), &options, &mut SystemRng)
        .expect("writes");
    for _ in 0..3 {
        let (result, took) = timed(|| {
            let pfx = Pfx::from_der(&der, &Limits::default())?;
            pfx.decrypt_all(b"pw").map(|_| ())
        });
        assert_eq!(result, Ok(()));
        eprintln!("1,000,000 iterations of PBKDF2-HMAC-SHA3-224: {took:?}");
    }
}
