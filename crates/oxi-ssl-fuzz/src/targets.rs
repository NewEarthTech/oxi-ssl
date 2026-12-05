//! The fuzz targets: one row per parser.

use oxi_ssl_asn1::{
    BitString, GeneralizedTime, Ia5String, Integer, Null, ObjectIdentifier, OctetString,
    PrintableString, Reader, Tag, UtcTime, Utf8String, Writer,
};
use oxi_ssl_cli::Io;
use oxi_ssl_cli::opts::{Entry, Spec, Token, Value};
use oxi_ssl_pkcs::{DecodeOptions, PrivateKey, PrivateKeyInfo, PublicKey, SubjectPublicKeyInfo};

use crate::mutate::Format;
use crate::rng::Rng;

/// What one run of a target made of its input.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The parser refused the input.
    Rejected,
    /// The parser accepted the input, and every check on it held.
    Accepted,
    /// The parser accepted the input, but what it wrote back differs from
    /// what it read.
    Mismatch(String),
}

/// What a target checks beyond the absence of a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invariant {
    /// Only that the parser returns.
    NoPanic,
    /// Also that whatever the parser accepts writes back to the same bytes.
    RoundTrip,
}

/// One fuzz target.
pub struct Target {
    /// The name `oxi-ssl-fuzz run` takes.
    pub name: &'static str,
    /// One line on what the target runs.
    pub about: &'static str,
    /// What the input is, which picks the mutators and the dictionary.
    pub format: Format,
    /// File patterns, relative to the repository root, whose files seed the
    /// corpus. A `*` matches within one path component.
    pub seeds: &'static [&'static str],
    /// The checks the target makes.
    pub invariant: Invariant,
    /// The largest input the mutators make.
    pub max_len: usize,
    /// How long one input may run before it counts as a hang, in
    /// milliseconds of a coverage build, which runs several times slower
    /// than a release build.
    pub timeout_ms: u64,
    /// Runs one input.
    pub run: fn(&[u8]) -> Outcome,
}

/// Every target, in the order `list` prints them.
pub const TARGETS: &[Target] = &[
    Target {
        name: "der",
        about: "the DER Reader walked generically, every primitive type decoded and written back",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/*.der",
            "crates/oxi-ssl-fuzz/corpus/der/*",
        ],
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        timeout_ms: 2_000,
        run: der,
    },
    Target {
        name: "pem",
        about: "PEM decode and decode_all, every block encoded and decoded again",
        format: Format::Pem,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.pem",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/errors/*.pem",
            "crates/oxi-ssl-fuzz/corpus/pem/*",
        ],
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        timeout_ms: 2_000,
        run: pem,
    },
    Target {
        name: "private-key",
        about: "PrivateKey and PrivateKeyInfo from DER and PEM, written back; no SLH-DSA s-set seeds, whose keys take seconds each to check",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/E*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/ML-*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/P-*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/SLH-DSA-*f/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/X*/priv*",
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.pkcs8.der",
            "crates/oxi-ssl-fuzz/corpus/private-key/*",
        ],
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        timeout_ms: 30_000,
        run: private_key,
    },
    Target {
        name: "public-key",
        about: "PublicKey and SubjectPublicKeyInfo from DER and PEM, written back",
        format: Format::Der,
        seeds: &[
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/pub.der",
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/pub.pem",
            "crates/oxi-ssl-conformance/vectors/oracle-der/*.spki.der",
            "crates/oxi-ssl-fuzz/corpus/public-key/*",
        ],
        invariant: Invariant::RoundTrip,
        max_len: 1 << 16,
        timeout_ms: 5_000,
        run: public_key,
    },
    Target {
        name: "cli-opts",
        about: "the CLI option parser over NUL-separated argument lists, and help, list, and version",
        format: Format::Args,
        seeds: &["crates/oxi-ssl-fuzz/corpus/cli-opts/*"],
        invariant: Invariant::NoPanic,
        max_len: 4096,
        timeout_ms: 2_000,
        run: cli_opts,
    },
];

/// A target that fails in every way the engine must catch, on inputs that
/// start with the failure's name. It is not listed and CI never runs it;
/// the engine's own tests drive it.
pub const SELFTEST: Target = Target {
    name: "selftest",
    about: "fails on purpose: panic, abort, hang, alloc, stack, mismatch",
    format: Format::Args,
    seeds: &[],
    invariant: Invariant::RoundTrip,
    max_len: 64,
    timeout_ms: 1_000,
    run: selftest,
};

/// The target called `name`, the hidden self-test included.
pub fn find(name: &str) -> Option<&'static Target> {
    TARGETS
        .iter()
        .chain(core::iter::once(&SELFTEST))
        .find(|target| target.name == name)
}

/// Compares what a parser read with what it wrote.
fn round_trip(what: &str, read: &[u8], written: &[u8]) -> Outcome {
    if read == written {
        return Outcome::Accepted;
    }
    let at = read
        .iter()
        .zip(written)
        .position(|(a, b)| a != b)
        .unwrap_or(read.len().min(written.len()));
    Outcome::Mismatch(format!(
        "{what}: read {} bytes, wrote {}, first difference at offset {at}",
        read.len(),
        written.len()
    ))
}

/// Combines the outcomes of several checks on one input: the first
/// mismatch, else whether any accepted.
fn combine(outcomes: impl IntoIterator<Item = Outcome>) -> Outcome {
    let mut accepted = false;
    for outcome in outcomes {
        match outcome {
            Outcome::Mismatch(_) => return outcome,
            Outcome::Accepted => accepted = true,
            Outcome::Rejected => {}
        }
    }
    if accepted {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    }
}

fn der(input: &[u8]) -> Outcome {
    let mut reader = Reader::new(input);
    let mut writer = Writer::new();
    match copy_elements(&mut reader, &mut writer) {
        Ok(()) => round_trip("DER", input, &writer.into_vec()),
        Err(_) => Outcome::Rejected,
    }
}

/// Reads every element through the typed reader for its tag, and writes
/// each back through the writer.
fn copy_elements(reader: &mut Reader<'_>, writer: &mut Writer) -> Result<(), oxi_ssl_asn1::Error> {
    while let Some(tag) = reader.peek_tag()? {
        if tag.is_constructed() {
            let mut inner = reader.read_constructed(tag)?;
            writer.constructed(tag, |w| copy_elements(&mut inner, w))?;
            inner.finish()?;
            continue;
        }
        match tag {
            Tag::BOOLEAN => writer.write(&reader.read::<bool>()?),
            Tag::INTEGER => {
                if let Ok(Some(small)) = reader.clone().read_optional::<u64>() {
                    reader.read::<Integer>()?;
                    writer.write(&small);
                } else {
                    let integer: Integer = reader.read()?;
                    let _ = integer.is_negative();
                    writer.write(&integer);
                }
            }
            Tag::BIT_STRING => writer.write(&reader.read::<BitString>()?),
            Tag::OCTET_STRING => writer.write(&reader.read::<OctetString>()?),
            Tag::NULL => writer.write(&reader.read::<Null>()?),
            Tag::OBJECT_IDENTIFIER => {
                let oid: ObjectIdentifier = reader.read()?;
                let _ = oid.to_string();
                writer.write(&oid);
            }
            Tag::UTF8_STRING => writer.write(&reader.read::<Utf8String>()?),
            Tag::PRINTABLE_STRING => writer.write(&reader.read::<PrintableString>()?),
            Tag::IA5_STRING => writer.write(&reader.read::<Ia5String>()?),
            Tag::UTC_TIME => writer.write(&reader.read::<UtcTime>()?),
            Tag::GENERALIZED_TIME => writer.write(&reader.read::<GeneralizedTime>()?),
            _ => {
                let element = reader.read_element()?;
                writer.element(element.tag(), element.contents());
            }
        }
    }
    Ok(())
}

fn pem(input: &[u8]) -> Outcome {
    let first = oxi_ssl_pem::decode(input);
    let Ok(blocks) = oxi_ssl_pem::decode_all(input) else {
        return Outcome::Rejected;
    };
    if let (Ok(first), Some(block)) = (&first, blocks.first())
        && (first.label != block.label || first.contents != block.contents)
    {
        return Outcome::Mismatch("decode and decode_all disagree on the first block".into());
    }
    combine(blocks.iter().map(|block| {
        let text = oxi_ssl_pem::encode(&block.label, &block.contents);
        match oxi_ssl_pem::decode(text.as_bytes()) {
            Ok(again) if again.label == block.label => {
                round_trip("PEM contents", &block.contents, &again.contents)
            }
            Ok(_) => Outcome::Mismatch("encode changed the label".into()),
            Err(error) => Outcome::Mismatch(format!("encode wrote text decode refuses: {error}")),
        }
    }))
}

/// A generator for the ML-KEM pairwise test that gives the same bytes on
/// every run, so every input replays exactly.
struct FixedRng(Rng);

impl oxi_ssl_rand::Rng for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
        for byte in dest {
            *byte = self.0.byte();
        }
        Ok(())
    }
}

fn read_private_key(der: &[u8]) -> Result<PrivateKey, oxi_ssl_pkcs::Error> {
    PrivateKey::from_der_with(der, &DecodeOptions::default(), &mut FixedRng(Rng::new(0)))
}

fn private_key(input: &[u8]) -> Outcome {
    let from_pem = match PrivateKey::from_pem_with(
        input,
        &DecodeOptions::default(),
        &mut FixedRng(Rng::new(0)),
    ) {
        Ok(key) => {
            let block = oxi_ssl_pem::decode_all(input)
                .ok()
                .and_then(|blocks| {
                    blocks
                        .into_iter()
                        .find(|block| block.label == "PRIVATE KEY")
                })
                .map(|block| block.contents.clone())
                .unwrap_or_default();
            private_key_written_back(&block, Ok(key))
        }
        Err(_) => Outcome::Rejected,
    };
    combine([
        private_key_info(input),
        private_key_written_back(input, read_private_key(input)),
        from_pem,
    ])
}

/// A PrivateKeyInfo writes back to its input, except that a v2 structure
/// with no public key comes back as v1, as the crate documents.
fn private_key_info(input: &[u8]) -> Outcome {
    let Ok(info) = PrivateKeyInfo::from_der(input) else {
        return Outcome::Rejected;
    };
    let version = Reader::new(input)
        .read_sequence()
        .and_then(|mut fields| fields.read::<u64>());
    if version == Ok(1) && info.public_key.is_none() {
        return Outcome::Accepted;
    }
    round_trip("PrivateKeyInfo", input, &info.to_der())
}

/// A key writes DER that reads back as a key that writes the same DER.
/// When it writes the very DER it was read from, reading that again would
/// repeat the first read, so the check stops there.
fn private_key_written_back(read: &[u8], key: Result<PrivateKey, oxi_ssl_pkcs::Error>) -> Outcome {
    let Ok(key) = key else {
        return Outcome::Rejected;
    };
    let _ = key.public_key().to_der();
    let written = key.to_der();
    if written.as_slice() == read {
        return Outcome::Accepted;
    }
    match read_private_key(&written) {
        Ok(again) => round_trip("PrivateKey", &written, &again.to_der()),
        Err(error) => Outcome::Mismatch(format!("PrivateKey wrote DER it refuses: {error}")),
    }
}

fn public_key(input: &[u8]) -> Outcome {
    let spki = match SubjectPublicKeyInfo::from_der(input) {
        Ok(spki) => round_trip("SubjectPublicKeyInfo", input, &spki.to_der()),
        Err(_) => Outcome::Rejected,
    };
    combine([
        spki,
        public_key_written_back(PublicKey::from_der(input)),
        public_key_written_back(PublicKey::from_pem(input)),
    ])
}

fn public_key_written_back(key: Result<PublicKey, oxi_ssl_pkcs::Error>) -> Outcome {
    let Ok(key) = key else {
        return Outcome::Rejected;
    };
    let written = key.to_der();
    match PublicKey::from_der(&written) {
        Ok(again) if again == key => round_trip("PublicKey", &written, &again.to_der()),
        Ok(_) => Outcome::Mismatch("PublicKey read back as another key".into()),
        Err(error) => Outcome::Mismatch(format!("PublicKey wrote DER it refuses: {error}")),
    }
}

/// An option table with every kind of value the parser knows, the lone
/// `-` that `dgst` lists, and a parameter.
const SPEC: Spec = Spec {
    command: "fuzz",
    usage: "[options] [file...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("hex", "A flag"),
        Entry::opt("", Value::None, "Any supported digest"),
        Entry::Section("Values"),
        Entry::opt("name", Value::Str, "A string"),
        Entry::opt("in", Value::InFile, "An input file"),
        Entry::opt("out", Value::OutFile, "An output file"),
        Entry::opt("inform", Value::Format, "A format"),
        Entry::opt("num", Value::Positive, "A positive number"),
        Entry::opt("offset", Value::Int, "A number"),
        Entry::Param("file", "Files to read"),
    ],
};

/// Commands that only print, so running them on any arguments touches no
/// file.
const PRINTING_COMMANDS: [&str; 3] = ["help", "list", "version"];

fn cli_opts(input: &[u8]) -> Outcome {
    let args: Vec<String> = input
        .split(|&byte| byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    match SPEC.parse(&args) {
        Ok(parsed) => {
            let _ = (
                parsed.flag("hex"),
                parsed.value("out"),
                parsed.values("name").count(),
            );
        }
        Err(error) => {
            let _ = error.lines();
        }
    }
    let mut parser = SPEC.parser(&args);
    for token in parser.by_ref() {
        if let Ok(Token::Unlisted(name)) = token {
            let _ = oxi_ssl_hash::Algorithm::from_name(&name);
        }
    }
    let _ = parser.params();
    if args
        .first()
        .is_some_and(|command| PRINTING_COMMANDS.contains(&command.as_str()))
    {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: &mut &[][..],
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        );
    }
    Outcome::Accepted
}

fn selftest(input: &[u8]) -> Outcome {
    if input.starts_with(b"panic") {
        panic!("selftest panic");
    }
    if input.starts_with(b"abort") {
        std::process::abort();
    }
    if input.starts_with(b"hang") {
        loop {
            std::hint::spin_loop();
        }
    }
    if input.starts_with(b"alloc") {
        let mut held = Vec::new();
        loop {
            held.push(vec![1u8; 16 << 20]);
            std::hint::black_box(&held);
        }
    }
    if input.starts_with(b"stack") {
        return recurse(input.len());
    }
    if input.starts_with(b"mismatch") {
        return Outcome::Mismatch("selftest mismatch".into());
    }
    Outcome::Accepted
}

fn recurse(depth: usize) -> Outcome {
    if depth == usize::MAX {
        return Outcome::Accepted;
    }
    let frame = std::hint::black_box([depth as u8; 512]);
    match recurse(depth + 1) {
        Outcome::Rejected => Outcome::Rejected,
        _ if frame[0] == 0 => Outcome::Accepted,
        other => other,
    }
}
