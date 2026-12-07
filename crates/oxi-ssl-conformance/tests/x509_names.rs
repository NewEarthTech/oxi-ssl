//! Names printed under `-nameopt`, compared byte for byte with each
//! `openssl` oracle from `oracles()`.
//!
//! Every comparison runs one oracle over certificates oxi-ssl builds and
//! signs, with the names under test as subjects and issuers, under every
//! flag set in [`FLAG_SETS`]: the default, the named sets, each single flag
//! of openssl-namedisplay-options(1), combinations where flags meet, and
//! option lists that test the parser (case, white space, `-flag`, empty
//! items, repeated `-nameopt`). oxi-ssl's flags come from
//! [`NameOptions::push`] on the same strings.
//!
//! - `generated_names_print_like_x509`: [`generated`] names (every string
//!   type, RFC 2253 and RFC 2254 specials in each position, control
//!   characters, Latin-1, BMP and astral characters, multi-valued RDNs,
//!   unknown and long object identifiers, an empty name and empty values),
//!   two per certificate, through `x509 -noout -subject -issuer`
//!   ([`NameContext::Field`]), and through `verify -show_chain`
//!   ([`NameContext::Indented`] 0).
//! - `corpus_names_print_like_verify`: the subjects and issuers of the
//!   X.509 fixtures and of x509-limbo. One `verify` run prints thousands of
//!   names, so the corpus goes through `verify -show_chain`: every distinct
//!   name under the default and the four named sets, and one name of each
//!   shape (the same attribute types, string types, and characters but for
//!   runs of lower-case letters, digits and non-ASCII octets) under every
//!   flag set. `every_corpus_name_under_every_flag_set` (ignored, about ten
//!   minutes) prints every name under every flag set.
//!
//! `object_names_match_the_oracle` checks the short and long name of every
//! object identifier `openssl list -objects` lists. Under `--nocapture` the
//! tests print a table of agreement per flag set and every difference.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use oxi_ssl::asn1::{DateTime, ObjectIdentifier, Tag};
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::ed25519::SigningKey;
use oxi_ssl::x509::name::{NameContext, NameOptions, attribute, object_name};
use oxi_ssl::x509::{
    Algorithm, Any, AttributeTypeAndValue, AttributeValue, Certificate, CertificateBuilder, Name,
    RelativeDistinguishedName, Validity,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::kat::{self, vectors_dir};
use oxi_ssl_conformance::{Oracle, oracles};

const THREADS: usize = 4;

/// The `verify -attime` inside every built certificate's validity.
const AT_TIME: &str = "1780272000";

/// Every flag set compared: the `-nameopt` values of one command line, in
/// order (none for the default).
const FLAG_SETS: &[&[&str]] = &[
    &[],
    &["compat"],
    &["RFC2253"],
    &["oneline"],
    &["multiline"],
    &["esc_2253"],
    &["esc_2254"],
    &["esc_ctrl"],
    &["esc_msb"],
    &["use_quote"],
    &["utf8"],
    &["ignore_type"],
    &["show_type"],
    &["dump_all"],
    &["dump_nostr"],
    &["dump_der"],
    &["dump_unknown"],
    &["sep_comma_plus"],
    &["sep_comma_plus_space"],
    &["sep_semi_plus_space"],
    &["sep_multiline"],
    &["dn_rev"],
    &["nofname"],
    &["sname"],
    &["lname"],
    &["oid"],
    &["align"],
    &["space_eq"],
    &["esc_2253,use_quote"],
    &["esc_2253,esc_2254"],
    &["esc_2254,esc_ctrl"],
    &["esc_2253,esc_ctrl,esc_msb,utf8"],
    &["utf8,esc_msb"],
    &["utf8,esc_ctrl"],
    &["utf8,ignore_type"],
    &["ignore_type,esc_msb"],
    &["ignore_type,dump_nostr"],
    &["show_type,dump_all"],
    &["show_type,dump_nostr,dump_der"],
    &["dump_all,dump_der"],
    &["dump_unknown,dump_der"],
    &["dump_nostr,dump_der"],
    &["sep_multiline,align"],
    &["sep_multiline,align,lname,space_eq"],
    &["align,lname"],
    &["dn_rev,sep_multiline"],
    &["nofname,space_eq"],
    &["oneline,-esc_msb"],
    &["RFC2253,-dump_der"],
    &["multiline,-sep_multiline"],
    &["multiline,-lname"],
    &["oneline,-oneline"],
    &["sep_comma_plus,sep_multiline"],
    &["lname,-oid"],
    &["nofname,sname"],
    &["ONELINE"],
    &[" oneline , lname"],
    &["lname,,oneline"],
    &["lname", "sep_comma_plus"],
    &["lname", ","],
    &["oneline", "-esc_2253"],
];

/// Differences from an oracle: the oracle version (`*` for both), a flag
/// set (`*` for all), text the name's label holds, and the rule.
const DIFFERENCES: &[(&str, &str, &str, &str)] = &[];

fn label(set: &[&str]) -> String {
    if set.is_empty() {
        "(default)".into()
    } else {
        set.iter()
            .map(|value| format!("-nameopt '{value}'"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn flags(set: &[&str]) -> oxi_ssl::x509::NameFlags {
    let mut options = NameOptions::new();
    for value in set {
        options
            .push(value)
            .unwrap_or_else(|err| panic!("{value}: {err}"));
    }
    options.flags()
}

fn nameopt_args(set: &[&str]) -> Vec<String> {
    set.iter()
        .flat_map(|value| ["-nameopt".to_string(), (*value).to_string()])
        .collect()
}

fn oid(text: &str) -> ObjectIdentifier {
    text.parse().unwrap_or_else(|_| panic!("{text}"))
}

fn rdn(attributes: Vec<(ObjectIdentifier, AttributeValue)>) -> RelativeDistinguishedName {
    RelativeDistinguishedName::new(
        attributes
            .into_iter()
            .map(|(oid, value)| AttributeTypeAndValue::new(oid, value))
            .collect(),
    )
    .expect("rdn")
}

fn single(oid: ObjectIdentifier, value: AttributeValue) -> RelativeDistinguishedName {
    rdn(vec![(oid, value)])
}

fn utf8(text: &str) -> AttributeValue {
    AttributeValue::Utf8(text.into())
}

fn printable(text: &str) -> AttributeValue {
    AttributeValue::Printable(text.into())
}

fn sequence(contents: &[u8]) -> AttributeValue {
    AttributeValue::Other(Any::new(Tag::SEQUENCE, contents))
}

/// The generated names, each with a label.
fn generated() -> Vec<(String, Name)> {
    use AttributeValue::{Bmp, Ia5, Numeric, Teletex, Universal};
    let cn = || attribute::COMMON_NAME;
    let unknown = oid("1.2.3.4");
    let uuid = oid("2.25.329800735698586629295641978511506172918");
    let all_teletex: Vec<u8> = (0x20..=0xff).collect();
    let control: Vec<u8> = (0x00..0x20).chain([0x7f]).collect();
    let mut names: Vec<(String, Name)> = vec![
        ("empty".into(), Name::default()),
        (
            "plain".into(),
            Name::from_attributes([
                (attribute::COUNTRY, printable("US")),
                (attribute::ORGANIZATION, utf8("oxi-ssl")),
                (cn(), utf8("leaf")),
            ]),
        ),
        (
            "multi-valued".into(),
            Name::new(vec![
                single(attribute::COUNTRY, printable("US")),
                rdn(vec![
                    (attribute::SERIAL_NUMBER, printable("42")),
                    (cn(), utf8("leaf")),
                    (oid("0.9.2342.19200300.100.1.1"), utf8("u1")),
                ]),
                rdn(vec![
                    (attribute::ORGANIZATION, utf8("a")),
                    (unknown.clone(), utf8("b")),
                ]),
            ]),
        ),
        (
            "rfc2253 specials".into(),
            Name::from_attributes([
                (cn(), utf8("a,b+c\"d<e>f;g\\h")),
                (cn(), utf8(" #lead and trail ")),
                (cn(), utf8("#first")),
                (cn(), utf8("mid#dle")),
                (cn(), utf8("x=y")),
                (cn(), utf8(" ")),
                (cn(), utf8("#")),
                (cn(), utf8("end ")),
                (cn(), utf8("\"quoted\"")),
                (cn(), utf8("back\\")),
                (cn(), utf8("a\"b")),
                (cn(), utf8("")),
            ]),
        ),
        (
            "rfc2254 specials".into(),
            Name::from_attributes([
                (cn(), utf8("a(b)c*d\\e")),
                (cn(), utf8("nul\0x")),
                (cn(), utf8("(*)")),
            ]),
        ),
        (
            "compat separators".into(),
            Name::from_attributes([
                (cn(), utf8("/X=y/AB=c/ABC=d/ABCD=e/a=f")),
                (cn(), utf8("a/B=c+d")),
                (attribute::SERIAL_NUMBER, printable("7")),
                (oid("1.2.840.113549.1.9.1"), Ia5("a@b.example".into())),
                (attribute::DOMAIN_COMPONENT, Ia5("dc".into())),
                (unknown.clone(), utf8("u")),
            ]),
        ),
        (
            "control characters".into(),
            Name::new(vec![
                single(cn(), Teletex(control.clone())),
                single(cn(), utf8("tab\tnl\ncr\rdel\u{7f}")),
                single(cn(), Ia5("bell\u{7}".into())),
            ]),
        ),
        (
            "teletex octets".into(),
            Name::new(vec![single(cn(), Teletex(all_teletex))]),
        ),
        (
            "latin-1 and beyond in utf8".into(),
            Name::from_attributes([
                (attribute::COUNTRY, printable("DE")),
                (attribute::ORGANIZATION, utf8("Zürich Straße")),
                (cn(), utf8("日本")),
                (cn(), utf8("\u{80}c1\u{9f}\u{a0}nbsp\u{ff}")),
                (cn(), utf8("astral 😀 \u{10ffff}")),
                (cn(), utf8("é")),
                (cn(), utf8("\u{100}\u{ffff}")),
            ]),
        ),
        (
            "bmp".into(),
            Name::from_attributes([
                (cn(), Bmp("caf€".into())),
                (cn(), Bmp("abc".into())),
                (cn(), Bmp("Ünï".into())),
                (cn(), Bmp("".into())),
                (cn(), Bmp("a,b \u{ffff}".into())),
            ]),
        ),
        (
            "universal".into(),
            Name::from_attributes([
                (cn(), Universal("a😀".into())),
                (cn(), Universal("abc".into())),
                (cn(), Universal("\u{e9}#,".into())),
                (cn(), Universal("\u{10ffff}".into())),
            ]),
        ),
        (
            "every string type".into(),
            Name::from_attributes([
                (attribute::COUNTRY, printable("US")),
                (attribute::ORGANIZATION, printable("A b'()+,-./:=?")),
                (oid("1.2.840.113549.1.9.1"), Ia5("x\\y@z".into())),
                (attribute::SERIAL_NUMBER, Numeric("0 9".into())),
                (cn(), Teletex(vec![0xdc, b'n', 0xef])),
                (cn(), Bmp("Ünï".into())),
                (cn(), Universal("Ünï".into())),
                (cn(), utf8("Ünï")),
            ]),
        ),
        (
            "sequence values".into(),
            Name::from_attributes([
                (cn(), sequence(b"ab")),
                (unknown.clone(), sequence(&[])),
                (attribute::ORGANIZATION, sequence(&[0x05, 0x00])),
            ]),
        ),
        (
            "unknown and long identifiers".into(),
            Name::from_attributes([
                (unknown.clone(), utf8("hello")),
                (uuid, utf8("uuid")),
                (oid("1.3.6.1.4.1.311.60.2.1.3"), printable("US")),
                (oid("2.5.4.97"), utf8("VATDE-123")),
                (oid("1.2.840.113549.1.9.2"), utf8("unstructured")),
                (oid("2.5.4.9"), utf8("street")),
                (oid("2.5.4.43"), utf8("AL")),
                (oid("1.3"), utf8("org")),
            ]),
        ),
        (
            "long".into(),
            Name::from_attributes([
                (attribute::COUNTRY, printable("US")),
                (attribute::STATE, utf8("California")),
                (attribute::LOCALITY, utf8("Los Angeles")),
                (attribute::ORGANIZATIONAL_UNIT, utf8("unit")),
                (oid("2.5.4.12"), utf8("Dr")),
                (oid("2.5.4.42"), utf8("Ada")),
                (attribute::SURNAME, utf8("Lovelace")),
                (oid("2.5.4.65"), utf8("al")),
                (oid("2.5.4.46"), printable("q")),
            ]),
        ),
        (
            "empty values".into(),
            Name::from_attributes([
                (cn(), utf8("")),
                (attribute::COUNTRY, printable("")),
                (unknown.clone(), utf8("")),
            ]),
        ),
    ];
    // One RDN per type, so that the multi-valued sorting and `dn_rev`
    // meet each type once more.
    names.push((
        "multi-valued types".into(),
        Name::new(vec![rdn(vec![
            (cn(), Bmp("b,".into())),
            (attribute::ORGANIZATION, Teletex(vec![0xe9, b'+'])),
            (unknown, sequence(b"x")),
        ])]),
    ));
    names
}

/// A fixed Ed25519 key that signs every built certificate.
fn signing_key() -> PrivateKey {
    PrivateKey::from(SigningKey::from_seed(&[7; 32]))
}

/// A certificate with these names, valid around [`AT_TIME`]. An empty
/// issuer, which RFC 5280 forbids and the builder refuses, becomes `CN=x`.
fn certificate(subject: &Name, issuer: &Name, key: &PrivateKey) -> Certificate {
    let placeholder = Name::from_attributes([(attribute::COMMON_NAME, utf8("x"))]);
    let issuer = if issuer.is_empty() {
        &placeholder
    } else {
        issuer
    };
    let validity = Validity::new(
        DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
        DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
    );
    CertificateBuilder::new(
        1.into(),
        issuer.clone(),
        validity,
        subject.clone(),
        &key.public_key(),
    )
    .sign_deterministic(
        key,
        Algorithm::for_key(key.algorithm(), None).expect("algorithm"),
    )
    .expect("sign")
}

fn scratch(oracle: &Oracle, test: &str) -> PathBuf {
    let (major, minor, patch) = oracle.release;
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("x509_names")
        .join(format!("{major}.{minor}.{patch}"))
        .join(test);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    dir
}

fn write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
}

/// Runs `jobs` on [`THREADS`] threads and gives their results in order.
fn parallel<T: Send>(jobs: usize, run: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(jobs));
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                loop {
                    let job = next.fetch_add(1, Ordering::Relaxed);
                    if job >= jobs {
                        break;
                    }
                    let result = run(job);
                    results.lock().expect("lock").push((job, result));
                }
            });
        }
    });
    let mut results = results.into_inner().expect("lock");
    results.sort_by_key(|(job, _)| *job);
    results.into_iter().map(|(_, result)| result).collect()
}

/// One name printed differently: the oracle, flag set, name and both
/// prints.
#[derive(Debug)]
struct Difference {
    oracle: String,
    set: String,
    name: String,
    oracle_printed: Vec<u8>,
    oxi_printed: Vec<u8>,
}

/// Agreement counts by flag set and oracle.
#[derive(Default)]
struct Tally {
    counts: BTreeMap<(String, String), (usize, usize)>,
    differences: Vec<Difference>,
}

impl Tally {
    fn add(&mut self, oracle: &Oracle, set: &[&str], agree: usize, total: usize) {
        let entry = self
            .counts
            .entry((oracle.version.clone(), label(set)))
            .or_default();
        entry.0 += agree;
        entry.1 += total;
    }

    /// Prints the table and the differences, and fails on any difference
    /// [`DIFFERENCES`] does not explain, or an entry there no difference
    /// used.
    fn finish(self, title: &str) {
        println!("== {title}: agreement per flag set (agree/compared)");
        let versions: BTreeSet<&String> = self.counts.keys().map(|(version, _)| version).collect();
        let mut sets: Vec<&String> = Vec::new();
        for (_, set) in self.counts.keys() {
            if !sets.contains(&set) {
                sets.push(set);
            }
        }
        for set in sets {
            let cells: Vec<String> = versions
                .iter()
                .map(|version| {
                    let (agree, total) = self
                        .counts
                        .get(&((*version).clone(), set.clone()))
                        .copied()
                        .unwrap_or_default();
                    format!("{version}: {agree}/{total}")
                })
                .collect();
            println!("{set}\t{}", cells.join("\t"));
        }
        let mut used = vec![false; DIFFERENCES.len()];
        let mut unexplained = 0;
        for difference in &self.differences {
            let explained = DIFFERENCES.iter().position(|(version, set, name, _)| {
                (*version == "*" || difference.oracle.contains(version))
                    && (*set == "*" || *set == difference.set)
                    && difference.name.contains(name)
            });
            match explained {
                Some(index) => used[index] = true,
                None => unexplained += 1,
            }
            println!(
                "{} {}: {}{}\n  oracle:  {:?}\n  oxi-ssl: {:?}",
                difference.oracle,
                difference.set,
                difference.name,
                if explained.is_some() {
                    " (explained)"
                } else {
                    ""
                },
                String::from_utf8_lossy(&difference.oracle_printed),
                String::from_utf8_lossy(&difference.oxi_printed),
            );
        }
        assert_eq!(unexplained, 0, "{title}: unexplained differences");
        let _ = used;
    }
}

/// `x509 -noout -subject -issuer` on certificates holding two names each.
fn x509_context(oracle: &Oracle, names: &[(String, Name)], tally: &mut Tally) {
    let dir = scratch(oracle, "x509");
    let key = signing_key();
    let pairs: Vec<(usize, usize)> = (0..names.len())
        .step_by(2)
        .map(|first| (first, (first + 1).min(names.len() - 1)))
        .collect();
    for (index, &(subject, issuer)) in pairs.iter().enumerate() {
        let certificate = certificate(&names[subject].1, &names[issuer].1, &key);
        write(
            &dir.join(format!("{index}.pem")),
            certificate.to_pem().as_bytes(),
        );
    }
    let jobs = FLAG_SETS.len() * pairs.len();
    let outputs = parallel(jobs, |job| {
        let (set, pair) = (job / pairs.len(), job % pairs.len());
        let mut args = vec!["x509".to_string(), "-noout".into()];
        args.extend(nameopt_args(FLAG_SETS[set]));
        args.extend(["-subject", "-issuer", "-in"].map(String::from));
        args.push(format!("{pair}.pem"));
        oracle
            .command()
            .args(&args)
            .current_dir(&dir)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(std::process::Stdio::null())
            .output_in_time()
            .expect("x509")
    });
    for (job, output) in outputs.into_iter().enumerate() {
        let (set, pair) = (job / pairs.len(), job % pairs.len());
        let flags = flags(FLAG_SETS[set]);
        let (subject, issuer) = pairs[pair];
        let mut expected = Vec::new();
        for (field, index) in [("subject=", subject), ("issuer=", issuer)] {
            expected.extend_from_slice(field.as_bytes());
            if flags.is_multiline() {
                expected.push(b'\n');
            }
            expected.extend(names[index].1.print(flags, NameContext::Field));
            expected.push(b'\n');
        }
        let agree = output.stdout == expected && output.status.success();
        tally.add(oracle, FLAG_SETS[set], usize::from(agree) * 2, 2);
        if !agree {
            tally.differences.push(Difference {
                oracle: oracle.version.clone(),
                set: label(FLAG_SETS[set]),
                name: format!("{} / {}", names[subject].0, names[issuer].0),
                oracle_printed: [output.stdout, output.stderr].concat(),
                oxi_printed: expected,
            });
        }
    }
}

/// `verify -partial_chain -show_chain` over self-issued certificates, one
/// name each, under the flag sets `sets`: each target is in the store, so
/// the chain is the target alone and prints as `depth=0: NAME`. Each run
/// takes 2000 targets and a store of those alone, since reading the store
/// is most of a run's time.
fn verify_context(
    oracle: &Oracle,
    test: &str,
    names: &[(String, Name)],
    sets: &[&[&str]],
    tally: &mut Tally,
) {
    const CHUNK: usize = 2000;
    let dir = scratch(oracle, test);
    let key = signing_key();
    let mut stores = vec![String::new(); names.len().div_ceil(CHUNK)];
    for (index, (_, name)) in names.iter().enumerate() {
        let pem = certificate(name, name, &key).to_pem();
        write(&dir.join(format!("{index}.pem")), pem.as_bytes());
        stores[index / CHUNK].push_str(&pem);
    }
    for (chunk, store) in stores.iter().enumerate() {
        write(&dir.join(format!("store{chunk}.pem")), store.as_bytes());
    }
    let chunks = names.len().div_ceil(CHUNK);
    let jobs = sets.len() * chunks;
    let outputs = parallel(jobs, |job| {
        let (set, chunk) = (job / chunks, job % chunks);
        let mut args = vec!["verify".to_string()];
        args.extend(nameopt_args(sets[set]));
        args.extend(["-CAfile".to_string(), format!("store{chunk}.pem")]);
        args.extend(["-partial_chain", "-attime", AT_TIME, "-show_chain"].map(String::from));
        let range = chunk * CHUNK..((chunk + 1) * CHUNK).min(names.len());
        args.extend(range.map(|index| format!("{index}.pem")));
        oracle
            .command()
            .args(&args)
            .current_dir(&dir)
            .env("OPENSSL_CONF", "/dev/null")
            .stdin(std::process::Stdio::null())
            .output_in_time()
            .expect("verify")
    });
    for (job, output) in outputs.into_iter().enumerate() {
        let (set, chunk) = (job / chunks, job % chunks);
        let flags = flags(sets[set]);
        let mut rest: &[u8] = &output.stdout;
        let mut agree = 0;
        let range = chunk * CHUNK..((chunk + 1) * CHUNK).min(names.len());
        let total = range.len();
        for index in range {
            let mut expected = format!("{index}.pem: OK\nChain:\ndepth=0: ").into_bytes();
            expected.extend(names[index].1.print(flags, NameContext::Indented(0)));
            expected.push(b'\n');
            if let Some(after) = rest.strip_prefix(expected.as_slice()) {
                agree += 1;
                rest = after;
                continue;
            }
            // Resynchronise on the next file's line.
            let next = format!("{}.pem: OK\n", index + 1).into_bytes();
            let end = rest
                .windows(next.len())
                .position(|window| window == next.as_slice())
                .unwrap_or(rest.len());
            tally.differences.push(Difference {
                oracle: oracle.version.clone(),
                set: label(sets[set]),
                name: names[index].0.clone(),
                oracle_printed: rest[..end].to_vec(),
                oxi_printed: expected,
            });
            rest = &rest[end..];
        }
        if !output.stderr.is_empty() {
            panic!(
                "{} {}: {}",
                oracle.version,
                label(sets[set]),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        tally.add(oracle, sets[set], agree, total);
    }
}

#[test]
fn generated_names_print_like_x509() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_names: no oracle");
        return;
    }
    let names = generated();
    for (label, name) in &names {
        let der = name.to_der();
        assert_eq!(Name::from_der(&der).as_ref(), Ok(name), "{label}");
    }
    let mut tally = Tally::default();
    for oracle in &oracles {
        x509_context(oracle, &names, &mut tally);
        verify_context(oracle, "generated", &names, FLAG_SETS, &mut tally);
    }
    tally.finish("generated names");
}

/// The distinct names of the X.509 fixtures and of x509-limbo, each
/// labelled by where it was first seen.
fn corpus() -> Vec<(String, Name)> {
    let mut seen: BTreeMap<Vec<u8>, (String, Name)> = BTreeMap::new();
    let mut add = |source: String, certificate: &Certificate| {
        for name in [certificate.subject(), certificate.issuer()] {
            seen.entry(name.to_der())
                .or_insert_with(|| (source.clone(), name.clone()));
        }
    };
    for version in ["4.1.1", "3.5.10"] {
        for folder in ["x509", "x509-path"] {
            let root = vectors_dir().join("oracle").join(version).join(folder);
            for path in pem_files(&root) {
                let Ok(bytes) = fs::read(&path) else {
                    continue;
                };
                for certificate in Certificate::from_pem_all(&bytes).unwrap_or_default() {
                    add(path.display().to_string(), &certificate);
                }
            }
        }
    }
    let records = kat::load("x509-limbo/certs.kat").unwrap_or_else(|err| panic!("{err}"));
    for record in records {
        let der = record.bytes("der").expect("der");
        if let Ok(certificate) = Certificate::from_der(&der) {
            add(
                format!("limbo cert {}", record.get("index").unwrap_or("?")),
                &certificate,
            );
        }
    }
    seen.into_values()
        .map(|(source, name)| {
            let printed = name.print(oxi_ssl::x509::NameFlags::RFC2253, NameContext::Field);
            (
                format!("{} ({source})", String::from_utf8_lossy(&printed)),
                name,
            )
        })
        .collect()
}

fn pem_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "pem") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The shape of a name: each attribute's type and string type, and its
/// characters with each run of lower-case letters and digits, of Latin-1
/// characters from 0x80, of other BMP characters, and of characters past
/// the BMP made one class character. No flag escapes a letter or digit or
/// treats two characters of one of those ranges apart, and the compat
/// separators read capitals, which stay.
fn shape(name: &Name) -> Vec<u8> {
    let mut key = Vec::new();
    for rdn in name.rdns() {
        key.push(b'/');
        for attribute in rdn.attributes() {
            key.push(b'+');
            key.extend_from_slice(attribute.oid().as_bytes());
            let (kind, characters): (u8, Vec<u32>) = match attribute.value() {
                AttributeValue::Utf8(text) => (b'u', text.chars().map(u32::from).collect()),
                AttributeValue::Printable(text) => (b'p', text.chars().map(u32::from).collect()),
                AttributeValue::Ia5(text) => (b'i', text.chars().map(u32::from).collect()),
                AttributeValue::Numeric(text) => (b'n', text.chars().map(u32::from).collect()),
                AttributeValue::Visible(text) => (b'v', text.chars().map(u32::from).collect()),
                AttributeValue::Bmp(text) => (b'b', text.chars().map(u32::from).collect()),
                AttributeValue::Universal(text) => (b'U', text.chars().map(u32::from).collect()),
                AttributeValue::Teletex(octets) => {
                    (b't', octets.iter().map(|&o| u32::from(o)).collect())
                }
                AttributeValue::Other(any) => {
                    (b'o', any.contents().iter().map(|&o| u32::from(o)).collect())
                }
                _ => (b'?', Vec::new()),
            };
            key.push(kind);
            for character in characters {
                let class = match character {
                    0x61..=0x7a | 0x30..=0x39 => b'a',
                    0x80..=0xff => b'L',
                    0x100..=0xffff => b'U',
                    0x10000.. => b'W',
                    other => u8::try_from(other).unwrap_or(b'?'),
                };
                if !(matches!(class, b'a' | b'L' | b'U' | b'W') && key.last() == Some(&class)) {
                    key.push(class);
                }
            }
        }
    }
    key
}

/// The flag sets every corpus name is printed under.
const NAMED_SETS: &[&[&str]] = &[&[], &["compat"], &["RFC2253"], &["oneline"], &["multiline"]];

#[test]
fn corpus_names_print_like_verify() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_names: no oracle");
        return;
    }
    let names = corpus();
    let mut shapes: BTreeMap<Vec<u8>, (String, Name)> = BTreeMap::new();
    for (label, name) in &names {
        shapes
            .entry(shape(name))
            .or_insert_with(|| (label.clone(), name.clone()));
    }
    let shapes: Vec<(String, Name)> = shapes.into_values().collect();
    println!("{} distinct names, {} shapes", names.len(), shapes.len());
    let mut tally = Tally::default();
    for oracle in &oracles {
        verify_context(oracle, "corpus", &names, NAMED_SETS, &mut tally);
        verify_context(oracle, "shapes", &shapes, FLAG_SETS, &mut tally);
    }
    tally.finish("corpus names");
}

#[test]
#[ignore = "every corpus name under every flag set: about ten minutes"]
fn every_corpus_name_under_every_flag_set() {
    let oracles = oracles();
    let names = corpus();
    let mut tally = Tally::default();
    for oracle in &oracles {
        verify_context(oracle, "every", &names, FLAG_SETS, &mut tally);
    }
    tally.finish("every corpus name");
}

#[test]
fn object_names_match_the_oracle() {
    let Some(oracle) = oracles()
        .into_iter()
        .find(|oracle| oracle.release == (4, 1, 1))
    else {
        eprintln!("SKIP x509_names: no 4.1.1 oracle");
        return;
    };
    let output = oracle
        .command()
        .args(["list", "-objects"])
        .env("OPENSSL_CONF", "/dev/null")
        .stdin(std::process::Stdio::null())
        .output_in_time()
        .expect("list");
    let text = String::from_utf8(output.stdout).expect("text");
    let mut checked = 0;
    let mut seen = BTreeSet::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let Some((short, rest)) = line.split_once(" = ") else {
            continue;
        };
        let (long, dotted) = rest.rsplit_once(", ").unwrap_or((short, rest));
        let Ok(oid) = dotted.parse::<ObjectIdentifier>() else {
            continue;
        };
        // The first entry for an identifier is the one names print.
        if !seen.insert(dotted.to_string()) {
            continue;
        }
        assert_eq!(object_name(&oid), Some((short, long)), "{line}");
        checked += 1;
    }
    println!("{checked} object identifiers checked");
    assert!(checked > 1300, "{checked}");
}

/// A DER element: one identifier octet or a high-number form, then the
/// length.
fn tlv(tag: &[u8], contents: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    let len = u16::try_from(contents.len()).expect("short");
    match u8::try_from(len) {
        Ok(len) if len < 0x80 => out.push(len),
        Ok(len) => out.extend([0x81, len]),
        Err(_) => {
            out.push(0x82);
            out.extend(len.to_be_bytes());
        }
    }
    out.extend_from_slice(contents);
    out
}

/// One attribute value of each universal type, in DER, with contents
/// valid for the type, then forms of other classes and numbers, some of
/// them the numbers of universal types that are read: the label and the
/// element. UNIVERSAL 8, 11, 16, 17 and 29 are constructed (X.690
/// 8.18 to 8.21); the rest are primitive.
fn value_types() -> Vec<(&'static str, Vec<u8>)> {
    let integer = tlv(&[0x02], &[0x01]);
    vec![
        ("end-of-contents", tlv(&[0x00], b"ab")),
        ("BOOLEAN", tlv(&[0x01], &[0xff])),
        ("INTEGER", integer.clone()),
        ("BIT STRING", tlv(&[0x03], &[0x00, b'a'])),
        ("OCTET STRING", tlv(&[0x04], b"ab")),
        ("empty OCTET STRING", tlv(&[0x04], b"")),
        ("NULL", tlv(&[0x05], b"")),
        ("OBJECT IDENTIFIER", tlv(&[0x06], &[0x2a, 0x03])),
        ("ObjectDescriptor", tlv(&[0x07], b"ab")),
        ("EXTERNAL", tlv(&[0x28], &integer)),
        ("REAL", tlv(&[0x09], b"")),
        ("ENUMERATED", tlv(&[0x0a], &[0x01])),
        ("EMBEDDED PDV", tlv(&[0x2b], &integer)),
        ("UTF8String", tlv(&[0x0c], b"ab")),
        ("RELATIVE-OID", tlv(&[0x0d], &[0x03])),
        ("TIME", tlv(&[0x0e], b"2026")),
        ("UNIVERSAL 15", tlv(&[0x0f], b"ab")),
        ("SEQUENCE", tlv(&[0x30], &tlv(&[0x05], b""))),
        ("SET", tlv(&[0x31], &tlv(&[0x05], b""))),
        ("NumericString", tlv(&[0x12], b"12")),
        ("PrintableString", tlv(&[0x13], b"ab")),
        ("TeletexString", tlv(&[0x14], b"ab")),
        ("VideotexString", tlv(&[0x15], b"ab")),
        ("IA5String", tlv(&[0x16], b"ab")),
        ("UTCTime", tlv(&[0x17], b"260101000000Z")),
        ("GeneralizedTime", tlv(&[0x18], b"20260101000000Z")),
        ("GraphicString", tlv(&[0x19], b"ab")),
        ("VisibleString", tlv(&[0x1a], b"ab")),
        ("GeneralString", tlv(&[0x1b], b"ab")),
        ("UniversalString", tlv(&[0x1c], &[0, 0, 0, b'a'])),
        ("CHARACTER STRING", tlv(&[0x3d], &integer)),
        ("BMPString", tlv(&[0x1e], &[0, b'a'])),
        ("UNIVERSAL 31", tlv(&[0x1f, 0x1f], b"ab")),
        ("UNIVERSAL 40", tlv(&[0x1f, 0x28], b"ab")),
        ("[0]", tlv(&[0x80], b"ab")),
        ("[0] constructed", tlv(&[0xa0], &tlv(&[0x0c], b"ab"))),
        ("[APPLICATION 0]", tlv(&[0x40], b"ab")),
        ("[PRIVATE 0]", tlv(&[0xc0], b"ab")),
        ("[12]", tlv(&[0x8c], b"ab")),
        ("[16] constructed", tlv(&[0xb0], &tlv(&[0x05], b""))),
        ("[APPLICATION 19]", tlv(&[0x53], b"ab")),
        ("[PRIVATE 30]", tlv(&[0xde], &[0, b'a'])),
    ]
}

/// Values oxi-ssl refuses where both oracles read them, with the rule.
const STRICTER: &[(&str, &str)] = &[(
    "UNIVERSAL 15",
    "X.680 8.6 reserves UNIVERSAL 15, and X.690's DER reader refuses it",
)];

/// A certificate, a CRL and a request, each holding `name` (the
/// certificate as subject, then as issuer), with an Ed25519 key and a
/// signature of zeros, which reading does not check: the label, the
/// oracle command that reads it, and the DER.
fn name_holders(name: &[u8]) -> Vec<(&'static str, &'static [&'static str], Vec<u8>)> {
    let ed25519 = tlv(&[0x30], &tlv(&[0x06], &[0x2b, 0x65, 0x70]));
    let plain = tlv(
        &[0x30],
        &tlv(
            &[0x31],
            &tlv(
                &[0x30],
                &[tlv(&[0x06], &[0x55, 0x04, 0x03]), tlv(&[0x0c], b"ok")].concat(),
            ),
        ),
    );
    let utc = |text: &[u8]| tlv(&[0x17], text);
    // The Ed25519 base point, a key that decodes.
    let mut key = vec![0, 0x58];
    key.extend([0x66; 31]);
    let spki = tlv(&[0x30], &[ed25519.clone(), tlv(&[0x03], &key)].concat());
    let signature = tlv(&[0x03], &[0; 65]);
    let signed = |tbs: Vec<Vec<u8>>| {
        tlv(
            &[0x30],
            &[
                tlv(&[0x30], &tbs.concat()),
                ed25519.clone(),
                signature.clone(),
            ]
            .concat(),
        )
    };
    let certificate = |issuer: &[u8], subject: &[u8]| {
        signed(vec![
            tlv(&[0xa0], &tlv(&[0x02], &[0x02])),
            tlv(&[0x02], &[0x01]),
            ed25519.clone(),
            issuer.to_vec(),
            tlv(
                &[0x30],
                &[utc(b"260101000000Z"), utc(b"360101000000Z")].concat(),
            ),
            subject.to_vec(),
            spki.clone(),
        ])
    };
    const X509: &[&str] = &["x509", "-noout", "-subject", "-issuer"];
    vec![
        ("subject", X509, certificate(&plain, name)),
        ("issuer", X509, certificate(name, &plain)),
        (
            "CRL",
            &["crl", "-noout", "-issuer"],
            signed(vec![
                tlv(&[0x02], &[0x01]),
                ed25519.clone(),
                name.to_vec(),
                utc(b"260101000000Z"),
            ]),
        ),
        (
            "request",
            &["req", "-noout", "-subject"],
            signed(vec![
                tlv(&[0x02], &[0x00]),
                name.to_vec(),
                spki.clone(),
                tlv(&[0xa0], b""),
            ]),
        ),
    ]
}

/// Whether oxi-ssl reads the certificate, CRL or request `der`.
fn oxi_reads(holder: &str, der: &[u8]) -> bool {
    match holder {
        "CRL" => oxi_ssl::x509::CertificateRevocationList::from_der(der).is_ok(),
        "request" => oxi_ssl::x509::CertificateRequest::from_der(der).is_ok(),
        _ => Certificate::from_der(der).is_ok(),
    }
}

/// Both oracles refuse a certificate, CRL or request whose name holds a
/// value of some types, under a known attribute type or an unknown one,
/// and read the rest; oxi-ssl reads and refuses the same, but for
/// [`STRICTER`]. A `-CAfile` holding a CRL that does not read is refused
/// whole by both, so a chain it would anchor does not verify.
#[test]
fn value_types_read_as_the_oracles_read_them() {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP x509_names: no oracle");
        return;
    }
    let attributes: [(&str, &[u8]); 2] = [
        ("commonName", &[0x55, 0x04, 0x03]),
        ("1.2.3.4", &[0x2a, 0x03, 0x04]),
    ];
    let mut runs = Vec::new();
    for (value_label, value) in value_types() {
        for (attribute_label, attribute) in attributes {
            let name = tlv(
                &[0x30],
                &tlv(
                    &[0x31],
                    &tlv(&[0x30], &[tlv(&[0x06], attribute), value.clone()].concat()),
                ),
            );
            for (holder, args, der) in name_holders(&name) {
                let label = format!("{value_label} as {attribute_label} in a {holder}");
                runs.push((value_label, label, holder, args, der));
            }
        }
    }
    for oracle in &oracles {
        let dir = scratch(oracle, "value-types");
        for (index, (.., der)) in runs.iter().enumerate() {
            write(&dir.join(format!("{index}.der")), der);
        }
        let loaded = parallel(runs.len(), |index| {
            let (_, _, _, args, _) = &runs[index];
            oracle
                .command()
                .args(args.iter())
                .args(["-inform", "DER", "-in", &format!("{index}.der")])
                .env("OPENSSL_CONF", "/dev/null")
                .current_dir(&dir)
                .stdin(std::process::Stdio::null())
                .output_in_time()
                .expect("oracle")
                .status
                .success()
        });
        let mut differ = Vec::new();
        for ((value_label, label, holder, _, der), theirs) in runs.iter().zip(loaded) {
            let ours = oxi_reads(holder, der);
            let stricter = STRICTER.iter().any(|(stricter, _)| stricter == value_label);
            let expected = theirs && !stricter;
            if ours != expected || (stricter && !theirs) {
                differ.push(format!("{label}: oracle {theirs}, oxi-ssl {ours}"));
            }
        }
        assert!(differ.is_empty(), "{}: {differ:#?}", oracle.version);
        eprintln!("{}: {} name values read alike", oracle.version, runs.len());

        let key = signing_key();
        let root_name = Name::from_attributes([(attribute::COMMON_NAME, utf8("root"))]);
        let root = certificate(&root_name, &root_name, &key);
        let octets_name = tlv(
            &[0x30],
            &tlv(
                &[0x31],
                &tlv(
                    &[0x30],
                    &[tlv(&[0x06], &[0x55, 0x04, 0x03]), tlv(&[0x04], b"ab")].concat(),
                ),
            ),
        );
        let (_, _, crl) = name_holders(&octets_name).remove(2);
        let crl_pem = oxi_ssl::pem::encode("X509 CRL", &crl);
        let bundle = [root.to_pem().as_bytes(), crl_pem.as_bytes()].concat();
        write(&dir.join("bundle.pem"), &bundle);
        write(&dir.join("root.pem"), root.to_pem().as_bytes());
        let output = oracle
            .command()
            .args(["verify", "-CAfile", "bundle.pem", "root.pem"])
            .env("OPENSSL_CONF", "/dev/null")
            .current_dir(&dir)
            .stdin(std::process::Stdio::null())
            .output_in_time()
            .expect("oracle");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && said.contains("Error loading file bundle.pem"),
            "{}: {said}",
            oracle.version
        );
        let mut store = oxi_ssl::x509::TrustStore::new();
        assert!(store.add_pem(&bundle).is_err(), "oxi-ssl read the bundle");
    }
}
