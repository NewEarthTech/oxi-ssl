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
use oxi_ssl::rand::{Rng, SystemRng};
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
    let resolved = match pfx.mac_data() {
        Some(_) => Some(pfx.resolve_password(password).ok()?),
        None => None,
    };
    let password = resolved
        .as_ref()
        .map_or(Some(password), |resolved| resolved.password());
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
        iv: vec![2; 16],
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

/// Draws a SEQUENCE's first byte and then zeros, every time: salts and IVs
/// that are the same in every run and begin as DER does, which
/// [`with_integer`] must keep as they are.
struct DerShaped;

impl Rng for DerShaped {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl::rand::Error> {
        dest.fill(0);
        if let Some(first) = dest.first_mut() {
            *first = 0x30;
        }
        Ok(())
    }
}

/// A file whose MAC (`mac_only`) or, with no MAC, safe and key ask for
/// `iterations`, with its salts and IVs from [`DerShaped`].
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
        .to_der(Some(b"pw"), &options, &mut DerShaped)
        .expect("writes")
}

/// `der` with every INTEGER that holds `from` holding `to`, inside OCTET
/// STRINGs that hold one SEQUENCE too, so that a file can ask for more
/// iterations than writing it would be worth running. What the MAC covers
/// changes too, so only a file without one keeps a valid MAC. Bytes that do
/// not read whole as DER, such as an IV that begins as a SEQUENCE does, are
/// kept as they are.
fn with_integer(der: &[u8], from: u64, to: u64) -> Vec<u8> {
    let mut reader = Reader::new(der);
    let mut writer = Writer::new();
    while !reader.is_empty() {
        let Ok(element) = reader.read_element() else {
            return der.to_vec();
        };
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
            match pfx.mac_data() {
                Some(_) => pfx.decrypt_all(b"pw").map(|_| ()),
                None => pfx.decrypt_with(Some(b"pw")).map(|_| ()),
            }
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
        pfx.decrypt_with(Some(b"pw")).map(|_| ())
    });
    assert_eq!(result, Err(Error::WorkLimit));
    eprintln!(
        "bound | 400,000 + 400,000 iterations against a budget of 799,999 | WorkLimit | {took:?}"
    );
    assert!(took < CEILING);
    let (result, took) = timed(|| {
        let pfx = Pfx::from_der(&heavy, &limits)?;
        pfx.decrypt_with(Some(b"pw")).map(|bags| bags.len())
    });
    assert_eq!(result, Ok(2));
    eprintln!(
        "bound | 400,000 + 400,000 iterations against the default 1,000,000 | read | {took:?}"
    );
}

/// A file read with a PBMAC1 key length far past 64 bytes, 2^31 bytes or
/// HMAC-MD5's 0x02020080, and written back with its own MAC parameters is
/// refused before the key is allocated or derived: the pkcs12 fuzz
/// target's inputs, which aborted on the allocation and ran past its
/// deadline.
#[test]
fn a_read_pbmac1_key_length_bounds_the_writer() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("oxi-ssl-fuzz")
        .join("corpus")
        .join("pkcs12");
    for (name, key_len) in [
        ("pbmac1-key-length-2gib", 1 << 31),
        ("pbmac1-key-length-32mib-md5", 0x0202_0080),
    ] {
        let pfx = Pfx::from_der(&read(&corpus.join(name)), &Limits::default()).expect(name);
        let parameters = &pfx.mac_data().expect("a MAC").parameters;
        let MacAlgorithm::Pbmac1(pbmac1) = &parameters.algorithm else {
            panic!("{name}: PBMAC1")
        };
        assert_eq!(pbmac1.key_len, key_len, "{name}");
        let safes: Vec<SafeContents> = pfx
            .safes()
            .expect("safes")
            .iter()
            .map(|safe| safe.contents(None).expect("contents"))
            .collect();
        let (result, took) = timed(|| pkcs12::write(&safes, Some(parameters), Some(b"pw")));
        assert_eq!(result, Err(Error::InvalidParameters), "{name}");
        assert!(took < Duration::from_secs(1), "{name}: {took:?}");
    }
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
            pfx.decrypt_with(Some(b"pw")).map(|_| ())
        });
        assert_eq!(result, Ok(()));
        eprintln!("1,000,000 iterations of PBKDF2-HMAC-SHA3-224: {took:?}");
    }
}

/// `der` with the first occurrence of `from` replaced by `to`, which has
/// the same length.
fn replaced(der: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let at = der
        .windows(from.len())
        .position(|window| window == from)
        .expect("present");
    let mut out = der.to_vec();
    out[at..at + to.len()].copy_from_slice(to);
    out
}

/// A PFX around the AuthenticatedSafe `auth_safe`, with no MAC and the
/// authSafe of content type `content_type`.
fn pfx_around(content_type: &str, auth_safe: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.sequence(|w| {
        w.write(&3u64);
        w.sequence(|w| {
            w.write(&ObjectIdentifier::from_dotted(content_type));
            w.explicit(0, |w| w.write(&OctetString::new(auth_safe)));
        });
    });
    writer.into_vec()
}

/// The contents of a PFX's authSafe OCTET STRING: its AuthenticatedSafe.
fn auth_safe(der: &[u8]) -> Vec<u8> {
    let mut reader = Reader::new(der);
    let mut pfx = reader.read_sequence().expect("PFX");
    pfx.read_element().expect("version");
    let mut info = pfx.read_sequence().expect("ContentInfo");
    info.read::<ObjectIdentifier>().expect("data");
    let mut content = info.read_explicit(0).expect("[0]");
    content
        .read::<OctetString>()
        .expect("octets")
        .as_bytes()
        .to_vec()
}

const DATA: &str = "1.2.840.113549.1.7.1";

/// Structures each check exists for, each refused or read as its check
/// says, with any limit raised that is not the one under test.
#[test]
fn crafted_structures_meet_their_checks() {
    let read_with = |der: &[u8], limits: &Limits| {
        Pfx::from_der(der, limits)
            .and_then(|pfx| pfx.decrypt_with(Some(b"pw")).map(|bags| bags.len()))
    };
    let limits = Limits::default();
    let mut unlimited = Limits::default();
    unlimited.max_iterations = u32::MAX;
    unlimited.max_total_iterations = u64::MAX;

    // The bag budget runs across safes, and nested bags count against it.
    let two_safes = pkcs12::write(
        &[
            SafeContents {
                encryption: None,
                bags: other_bags(6_000),
            },
            SafeContents {
                encryption: None,
                bags: other_bags(6_000),
            },
        ],
        None,
        None,
    )
    .expect("writes");
    assert_eq!(read_with(&two_safes, &limits), Err(Error::TooManyBags));
    let one_nest = clear(vec![SafeBag::new(BagValue::SafeContents(other_bags(
        10_000,
    )))]);
    assert_eq!(read_with(&one_nest, &limits), Err(Error::TooManyBags));

    // Iteration counts of 2^31, which no reader takes, whatever the limits:
    // the MAC's, PBMAC1's, and a PKCS #12 scheme's.
    let key = PrivateKey::from(SigningKey::from_seed(&[5; 32]));
    let bags = || vec![SafeBag::new(BagValue::Key(KeyBag::from_key(&key)))];
    let count = NonZeroU32::new(2049).expect("nonzero");
    for mac in [
        MacOptions::Hmac {
            digest: Algorithm::Sha256,
            iterations: count,
            salt_len: 8,
        },
        MacOptions::Pbmac1 {
            prf: Pbkdf2Prf::HMAC_SHA256,
            hmac: Pbkdf2Prf::HMAC_SHA256,
            iterations: count,
            salt_len: 8,
        },
    ] {
        let parameters = mac.generate(&mut SystemRng).expect("salt");
        let safes = [SafeContents {
            encryption: None,
            bags: bags(),
        }];
        let der = pkcs12::write(&safes, Some(&parameters), Some(b"pw")).expect("writes");
        let over = with_integer(&der, 2049, 1 << 31);
        assert_eq!(
            Pfx::from_der(&over, &unlimited).err(),
            Some(Error::InvalidParameters),
            "{mac:?}"
        );
    }
    let des = Encryption::Pkcs12Pbe {
        cipher: oxi_ssl::pkcs::pkcs12::Pkcs12PbeCipher::DesEde3Cbc,
        iterations: count,
    };
    let safes = [SafeContents {
        encryption: Some(des.generate(&mut SystemRng).expect("salt")),
        bags: bags(),
    }];
    let der = pkcs12::write(&safes, None, Some(b"pw")).expect("writes");
    assert_eq!(read_with(&der, &unlimited), Ok(1));
    // Refused when the scheme is read, before anything is derived.
    let over = with_integer(&der, 2049, 1 << 31);
    let pfx = Pfx::from_der(&over, &unlimited).expect("reads");
    let safes = pfx.safes().expect("safes");
    assert_eq!(
        safes[0].encryption().map(Result::err),
        Some(Some(Error::InvalidParameters))
    );
    assert_eq!(read_with(&over, &unlimited), Err(Error::InvalidParameters));

    // An authSafe that public-key integrity mode signs is refused.
    let clear_file = clear(bags());
    let signed = pfx_around("1.2.840.113549.1.7.2", &auth_safe(&clear_file));
    assert_eq!(
        read_with(&signed, &limits),
        Err(Error::UnsupportedContentType)
    );
    assert_eq!(
        read_with(&pfx_around(DATA, &auth_safe(&clear_file)), &limits),
        Ok(1)
    );

    // An encryptedData with unprotected attributes reads.
    let encrypted = auth_safe(&der);
    let mut reader = Reader::new(&encrypted);
    let mut infos = reader.read_sequence().expect("AuthenticatedSafe");
    let mut info = infos.read_sequence().expect("ContentInfo");
    let content_type = info.read::<ObjectIdentifier>().expect("type");
    let mut wrapper = info.read_explicit(0).expect("[0]");
    let fields = wrapper
        .read_element()
        .expect("EncryptedData")
        .contents()
        .to_vec();
    let mut attribute = Writer::new();
    attribute.constructed(Tag::context_constructed(1), |w| {
        w.sequence(|w| {
            w.write(&ObjectIdentifier::from_dotted("1.2.3.4"));
            w.set_of(|w| w.write(&OctetString::new(b"unprotected")));
        });
    });
    let mut with_attributes = Writer::new();
    with_attributes.sequence(|w| {
        w.sequence(|w| {
            w.write(&content_type);
            w.explicit(0, |w| {
                w.sequence(|w| {
                    raw(w, &fields);
                    raw(w, &attribute.into_vec());
                });
            });
        });
    });
    let with_attributes = pfx_around(DATA, &with_attributes.into_vec());
    assert_eq!(read_with(&with_attributes, &unlimited), Ok(1));

    // Parameters where NULL or nothing belongs, and a PBMAC1 salt from
    // another source.
    let hmac = MacOptions::default()
        .generate(&mut SystemRng)
        .expect("salt");
    let safes = [SafeContents {
        encryption: None,
        bags: bags(),
    }];
    let with_hmac = pkcs12::write(&safes, Some(&hmac), Some(b"pw")).expect("writes");
    let sha256 = [
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];
    let mut odd = sha256;
    odd[9] = 0x04;
    let bad_digest = replaced(&with_hmac, &sha256, &odd);
    assert_eq!(
        Pfx::from_der(&bad_digest, &limits).err(),
        Some(Error::InvalidParameters)
    );
    let pbmac1 = MacOptions::Pbmac1 {
        prf: Pbkdf2Prf::HMAC_SHA1,
        hmac: Pbkdf2Prf::HMAC_SHA256,
        iterations: one(),
        salt_len: 16,
    }
    .generate(&mut SystemRng)
    .expect("salt");
    let with_pbmac1 = pkcs12::write(&safes, Some(&pbmac1), Some(b"pw")).expect("writes");
    let hmac_sha256 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09, 0x05, 0x00];
    let mut odd = hmac_sha256;
    odd[8] = 0x04;
    let bad_hmac = replaced(&with_pbmac1, &hmac_sha256, &odd);
    assert_eq!(
        Pfx::from_der(&bad_hmac, &limits).err(),
        Some(Error::InvalidParameters)
    );
    let MacAlgorithm::Pbmac1(parameters) = &pbmac1.algorithm else {
        panic!("PBMAC1")
    };
    let mut salt = vec![0x04, 0x10];
    salt.extend_from_slice(&parameters.salt);
    // A SEQUENCE where the OCTET STRING was, itself valid DER: an
    // AlgorithmIdentifier's place, the otherSource choice.
    let mut other_source = salt.clone();
    other_source[..4].copy_from_slice(&[0x30, 0x10, 0x04, 0x0e]);
    let bad_salt = replaced(&with_pbmac1, &salt, &other_source);
    assert_eq!(
        Pfx::from_der(&bad_salt, &limits).err(),
        Some(Error::UnsupportedMac)
    );
}

/// Writes `der`, one or more whole elements, as they are.
fn raw(writer: &mut Writer, der: &[u8]) {
    let mut reader = Reader::new(der);
    while let Ok(element) = reader.read_element() {
        writer.element(element.tag(), element.contents());
    }
}

/// A file whose MAC an attacker stripped, adding a key of their own in
/// front: `decrypt_all` refuses it, and only `decrypt_with`, as
/// `-nomacver` reads, gives its bags, the attacker's first.
#[test]
fn a_file_without_a_mac_is_refused_unless_asked_for() {
    let victim = PrivateKey::from(SigningKey::from_seed(&[1; 32]));
    let mut export = Export::default();
    export.key = Some(KeyBag::from_key(&victim));
    export.certificate = Some(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
    let der = export
        .to_der(Some(b"secret"), &ExportOptions::openssl(), &mut SystemRng)
        .expect("writes");
    let attacker = PrivateKey::from(SigningKey::from_seed(&[2; 32]));
    let injected = pkcs12::write(
        &[SafeContents {
            encryption: None,
            bags: vec![SafeBag::new(BagValue::Key(KeyBag::from_key(&attacker)))],
        }],
        None,
        None,
    )
    .expect("writes");
    let inner = |der: &[u8]| {
        let auth = auth_safe(der);
        let mut reader = Reader::new(&auth);
        reader
            .read_element()
            .expect("AuthenticatedSafe")
            .contents()
            .to_vec()
    };
    let mut infos = inner(&injected);
    infos.extend_from_slice(&inner(&der));
    let mut auth = Writer::new();
    auth.element(Tag::SEQUENCE, &infos);
    let forged = pfx_around(DATA, &auth.into_vec());
    let pfx = Pfx::from_der(&forged, &Limits::default()).expect("reads");
    assert!(pfx.mac_data().is_none());
    assert_eq!(pfx.decrypt_all(b"secret").err(), Some(Error::MissingMac));
    assert_eq!(
        pfx.resolve_password(b"secret").err(),
        Some(Error::MissingMac)
    );
    let bags = pfx
        .decrypt_with(Some(b"secret"))
        .expect("reads without the MAC");
    assert_eq!(bags.len(), 3);
    let BagValue::Key(first) = &bags[0].value else {
        panic!("a key first")
    };
    assert_eq!(
        first.private_key().expect("a key").public_key(),
        attacker.public_key()
    );
}
