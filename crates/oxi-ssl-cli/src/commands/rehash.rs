//! `rehash`: the hash links of a certificate folder (openssl-rehash(1)).
//!
//! Each folder named, or each of `SSL_CERT_DIR`'s, gets a symbolic link
//! `HHHHHHHH.N` to every file ending in `.pem`, `.crt`, `.cer`, or `.crl`
//! (in any case) that holds exactly one certificate or CRL in PEM, and
//! `HHHHHHHH.rN` for a CRL, where `HHHHHHHH` is the subject or issuer hash
//! `x509 -subject_hash` prints, or with `-old` the one `-subject_hash_old`
//! prints, and with `-compat` both. Files are read in byte order of their
//! names. A second file with the same SHA-1 fingerprint under one hash is
//! a duplicate and gets no link.
//!
//! Existing links, symbolic links named `HHHHHHHH.N` or `.rN` in any case,
//! where `N` is anything C's `strtoul` reads whole, kept as 16 bits, join
//! the hash they name, by the name they point to, before any file does. A
//! link whose number is below the count of files under its hash keeps it;
//! a file a kept link points to keeps the link; every other file takes the
//! lowest number free. A link that points to no file under its hash and
//! keeps no number is removed, unless `-n`; a file's own link that keeps no
//! number stays where it is, as the oracle leaves it. With `-v`, each
//! folder and each link kept, made, or removed is printed, hash by hash in
//! the order of the oracle's table: by `(hash + 1 for a CRL) mod 257`, the
//! hash made last first.
//!
//! A file whose PEM, certificate, CRL, or unencrypted private key does not
//! decode is skipped without a word, as the oracle skips it. A name that
//! holds no regular file, such as a folder or a device, is skipped with
//! the oracle's warning for a file that holds no one certificate or CRL,
//! and is never opened; a file is read up to
//! [`MAX_INPUT`](crate::stream::MAX_INPUT) bytes.
//!
//! The exit code counts the failures, as the oracle's does: a folder that
//! cannot be written, a file that cannot be read, a name that cannot be
//! cleared for a link, and a link that cannot be made.
//!
//! Where the oracle is not safe, oxi-ssl differs (docs/research/cli-utils.md,
//! "rehash"): it removes only symbolic links, never a file or a folder in
//! a link's place, which it reports as a failure instead; a stale link goes
//! by the name it was read under; a FIFO among the files, which hangs the
//! oracle, is skipped like any name that holds no regular file; a folder
//! named that is not a folder is judged writable from its metadata, so a
//! FIFO named there is never opened; and the exit code stops at 255 where
//! the oracle's wraps, so 256 failures never exit 0.
//!
//! Outside Unix, `rehash` makes no links and says so.
//!
//! The provider options are read as ADR 0012 places them
//! ([`Providers::take_all`]), and a provider that does not load exits 0,
//! as a usage error does.
//!
//! Not here yet: the default folder of an OpenSSL installation, which
//! oxi-ssl does not have: with no folder and no `SSL_CERT_DIR`, it
//! rehashes `/etc/ssl/certs`.

use std::path::{Path, PathBuf};

use oxi_ssl::hash::{Digest, Sha1};
use oxi_ssl::x509::{Certificate, CertificateRevocationList, Name, subject_hash};

use super::params::{self, Providers};
use super::x509::old_name_hash;
use super::{strerror, usage_error};
use crate::Io;
use crate::keys::file::read_input;
use crate::opts::{self, Entry, Spec};

pub(super) const SPEC: Spec = Spec {
    command: "rehash",
    usage: "[options] [directory...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("h", "Display this summary"),
        Entry::flag("compat", "Create both new- and old-style hash links"),
        Entry::flag("old", "Use old-style hash to generate links"),
        Entry::flag("n", "Do not remove existing links"),
        Entry::Section("Output options"),
        Entry::flag("v", "Verbose output"),
        Entry::Section("Provider options"),
        params::PROVIDER_PATH,
        params::PROVIDER,
        params::PROVPARAM,
        params::PROPQUERY,
        Entry::Param("directory", "One or more directories to process (optional)"),
    ],
};

/// The folder rehashed when none is named and `SSL_CERT_DIR` is unset.
const DEFAULT_DIR: &str = "/etc/ssl/certs";

/// The buckets of the oracle's table of hashes.
const BUCKETS: usize = 257;

/// The extensions of the files read, compared without case.
const EXTENSIONS: [&[u8]; 4] = [b"pem", b"crt", b"cer", b"crl"];

/// What a link names: a certificate's subject or a CRL's issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Certificate,
    Crl,
}

impl Kind {
    /// The text before the number in a link's name.
    const fn marker(self) -> &'static str {
        match self {
            Self::Certificate => "",
            Self::Crl => "r",
        }
    }

    const fn noun(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Crl => "CRL",
        }
    }
}

/// Which hashes name the links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    New,
    Old,
    Both,
}

/// A file or an existing link under one hash.
#[derive(Debug)]
struct Member {
    /// The file's name, or the name an existing link points to.
    name: Vec<u8>,
    /// The file's SHA-1 fingerprint; `None` for a link to no file read.
    fingerprint: Option<[u8; 20]>,
    /// The existing link to `name` with the lowest number.
    old: Option<OldLink>,
}

/// An existing link: its number, and the name it was read under, which
/// need not be the name its number makes (`HHHHHHHH.00` is number 0).
#[derive(Debug)]
struct OldLink {
    number: u16,
    name: Vec<u8>,
}

/// Every member under one hash of one kind.
#[derive(Debug)]
struct HashEntry {
    kind: Kind,
    hash: u32,
    members: Vec<Member>,
}

/// The oracle's table: each bucket's entries, the one made last first.
struct Table {
    buckets: Vec<Vec<HashEntry>>,
}

impl Table {
    fn new() -> Self {
        Self {
            buckets: (0..BUCKETS).map(|_| Vec::new()).collect(),
        }
    }

    fn entry(&mut self, kind: Kind, hash: u32) -> &mut HashEntry {
        let offset = match kind {
            Kind::Certificate => 0,
            Kind::Crl => 1,
        };
        let bucket = hash.wrapping_add(offset) as usize % BUCKETS;
        let entries = &mut self.buckets[bucket];
        let index = match entries
            .iter()
            .position(|entry| entry.kind == kind && entry.hash == hash)
        {
            Some(index) => index,
            None => {
                entries.insert(
                    0,
                    HashEntry {
                        kind,
                        hash,
                        members: Vec::new(),
                    },
                );
                0
            }
        };
        &mut entries[index]
    }

    /// Adds the existing link `link`, read under `hash`, pointing to
    /// `target`.
    fn add_link(&mut self, kind: Kind, hash: u32, target: Vec<u8>, link: OldLink) {
        let entry = self.entry(kind, hash);
        match entry
            .members
            .iter_mut()
            .find(|member| member.name == target)
        {
            Some(member) => {
                if member
                    .old
                    .as_ref()
                    .is_none_or(|old| link.number < old.number)
                {
                    member.old = Some(link);
                }
            }
            None => entry.members.push(Member {
                name: target,
                fingerprint: None,
                old: Some(link),
            }),
        }
    }

    /// Adds the file `name` under `hash`. False for a duplicate.
    fn add_file(&mut self, kind: Kind, hash: u32, name: &[u8], fingerprint: [u8; 20]) -> bool {
        let entry = self.entry(kind, hash);
        if entry
            .members
            .iter()
            .any(|member| member.fingerprint == Some(fingerprint))
        {
            return false;
        }
        match entry.members.iter_mut().find(|member| member.name == name) {
            Some(member) => member.fingerprint = Some(fingerprint),
            None => entry.members.push(Member {
                name: name.to_vec(),
                fingerprint: Some(fingerprint),
                old: None,
            }),
        }
        true
    }
}

/// What the command line asked for.
struct Request {
    style: Style,
    remove: bool,
    verbose: bool,
}

/// Runs `rehash`. A usage error exits 0, as the oracle's does.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    if Providers::default().take_all(&SPEC, args, io).is_err() {
        return 0;
    }
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            usage_error(SPEC.command, &SPEC, &error, io);
            return 0;
        }
    };
    if parsed.flag("h") {
        let _ = io.stderr.write_all(SPEC.help().as_bytes());
        return 0;
    }
    if !cfg!(unix) {
        say!(
            io.stderr,
            "rehash: symbolic links are not available on this platform"
        );
        return 1;
    }
    let style = if parsed.flag("compat") {
        Style::Both
    } else if parsed.flag("old") {
        Style::Old
    } else {
        Style::New
    };
    let request = Request {
        style,
        remove: !parsed.flag("n"),
        verbose: parsed.flag("v"),
    };
    let dirs: Vec<PathBuf> = if parsed.params.is_empty() {
        default_dirs()
    } else {
        parsed
            .params
            .iter()
            .map(|dir| opts::path(dir).into_owned())
            .collect()
    };
    let failures: usize = dirs.iter().map(|dir| rehash(dir, &request, io)).sum();
    u8::try_from(failures).unwrap_or(u8::MAX)
}

/// `SSL_CERT_DIR`'s folders, empty entries skipped, or [`DEFAULT_DIR`].
fn default_dirs() -> Vec<PathBuf> {
    match std::env::var_os("SSL_CERT_DIR") {
        Some(list) => std::env::split_paths(&list)
            .filter(|dir| !dir.as_os_str().is_empty())
            .collect(),
        None => vec![PathBuf::from(DEFAULT_DIR)],
    }
}

/// Rehashes one folder, and counts the failures, after saying what each
/// was.
fn rehash(dir: &Path, request: &Request, io: &mut Io<'_>) -> usize {
    let shown = dir.as_os_str().as_encoded_bytes();
    if !writable(dir) {
        say!(io.stderr, "Skipping ", shown, ", can't write");
        return 1;
    }
    if request.verbose {
        say!(io.stdout, "Doing ", shown);
    }
    let Ok(listing) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut names: Vec<Vec<u8>> = listing
        .flatten()
        .map(|entry| entry.file_name().as_encoded_bytes().to_vec())
        .collect();
    names.sort();
    let mut table = Table::new();
    let mut failures = 0;
    for name in &names {
        let path = dir.join(opts::path(name));
        if let Some((hash, kind, number)) = link_name(name) {
            if is_symlink(&path)
                && let Ok(target) = std::fs::read_link(&path)
            {
                let target = target.into_os_string().into_encoded_bytes();
                let link = OldLink {
                    number,
                    name: name.clone(),
                };
                table.add_link(kind, hash, target, link);
            }
            continue;
        }
        if !has_extension(name) {
            continue;
        }
        let regular = std::fs::metadata(&path).map(|metadata| metadata.is_file());
        let read = match regular {
            Ok(false) => Ok(Read::NotOne),
            Ok(true) | Err(_) => std::fs::File::open(&path).and_then(|file| {
                let size = file.metadata().map_or(0, |metadata| metadata.len());
                read_input(file, size).map(|text| read_object(&text))
            }),
        };
        let Ok(read) = read else {
            say!(
                io.stderr,
                "rehash: error: skipping ",
                name,
                ", cannot open file"
            );
            failures += 1;
            continue;
        };
        let (kind, subject, fingerprint) = match read {
            Read::One(object) => object,
            Read::Broken => continue,
            Read::NotOne => {
                say!(
                    io.stderr,
                    "rehash: warning: skipping ",
                    name,
                    ", it does not contain exactly one certificate or CRL in PEM format"
                );
                continue;
            }
        };
        let hashes = match request.style {
            Style::New => vec![subject_hash(&subject)],
            Style::Old => vec![old_name_hash(&subject)],
            Style::Both => vec![old_name_hash(&subject), subject_hash(&subject)],
        };
        for hash in hashes {
            if !table.add_file(kind, hash, name, fingerprint) {
                say!(
                    io.stderr,
                    "rehash: warning: skipping duplicate ",
                    kind.noun(),
                    " in ",
                    name
                );
            }
        }
    }
    for entry in table.buckets.iter().flatten() {
        failures += write_links(dir, entry, request, io);
    }
    failures
}

/// Keeps, makes, and removes the links of one hash, and counts the
/// failures, after saying what each was.
fn write_links(dir: &Path, entry: &HashEntry, request: &Request, io: &mut Io<'_>) -> usize {
    let files = entry
        .members
        .iter()
        .filter(|member| member.fingerprint.is_some())
        .count();
    let keeps = |member: &Member| {
        member
            .old
            .as_ref()
            .map(|old| old.number)
            .filter(|&old| usize::from(old) < files)
    };
    let mut taken: Vec<u16> = entry.members.iter().filter_map(keeps).collect();
    let link = |number: u16| format!("{:08x}.{}{number}", entry.hash, entry.kind.marker());
    let mut failures = 0;
    for member in &entry.members {
        if let Some(old) = keeps(member) {
            if request.verbose {
                say!(io.stdout, "link ", member.name, " -> ", link(old));
            }
            continue;
        }
        if member.fingerprint.is_none() {
            if let Some(old) = &member.old
                && request.remove
            {
                if request.verbose {
                    say!(io.stdout, "unlink ", old.name);
                }
                failures += unlink(&dir.join(opts::path(&old.name)), io);
            }
            continue;
        }
        let number = (0..=u16::MAX)
            .find(|number| !taken.contains(number))
            .unwrap_or(u16::MAX);
        taken.push(number);
        if request.verbose {
            say!(io.stdout, "link ", member.name, " -> ", link(number));
        }
        let path = dir.join(link(number));
        failures += unlink(&path, io);
        if let Err(error) = make_link(&member.name, &path) {
            say!(
                io.stderr,
                "rehash: Can't symlink ",
                member.name,
                ", ",
                strerror(&error)
            );
            failures += 1;
        }
    }
    failures
}

/// Whether `path` is a symbolic link, not followed.
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Clears `path` for a link: removes it when it is a symbolic link, and
/// says why not and counts a failure when anything else is there. Nothing
/// there is no failure.
fn unlink(path: &Path, io: &mut Io<'_>) -> usize {
    let why = match std::fs::symlink_metadata(path) {
        Err(_) => return 0,
        Ok(metadata) if metadata.file_type().is_symlink() => match std::fs::remove_file(path) {
            Ok(()) => return 0,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
            Err(error) => strerror(&error),
        },
        Ok(metadata) if metadata.is_dir() => "Is a directory".to_string(),
        Ok(_) => "Not a symbolic link".to_string(),
    };
    say!(
        io.stderr,
        "rehash: Can't unlink ",
        path.as_os_str().as_encoded_bytes(),
        ", ",
        why
    );
    1
}

#[cfg(unix)]
fn make_link(target: &[u8], link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(opts::path(target), link)
}

#[cfg(not(unix))]
fn make_link(_: &[u8], _: &Path) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Whether the folder can be written, as `access(2)` with `W_OK` says: a
/// folder takes a file made and removed at once, and anything else is
/// judged from its metadata, never opened, since opening a FIFO waits for
/// its other end.
fn writable(dir: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(dir) else {
        return false;
    };
    if !metadata.is_dir() {
        return may_write(&metadata);
    }
    let probe = dir.join(format!(".oxi-ssl-rehash-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(error) => error.kind() == std::io::ErrorKind::AlreadyExists,
    }
}

/// Whether the process may write the file of `metadata`, as `access(2)`
/// judges it from the real user and groups: the superuser may write
/// anything; anyone else by the owner's, the group's, or the others' write
/// bit, the first class they fall in. Without `/proc/self/status`, which
/// names them, any write bit will do.
#[cfg(unix)]
fn may_write(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode();
    match credentials() {
        None => mode & 0o222 != 0,
        Some((0, _)) => true,
        Some((user, _)) if user == metadata.uid() => mode & 0o200 != 0,
        Some((_, groups)) if groups.contains(&metadata.gid()) => mode & 0o020 != 0,
        Some(_) => mode & 0o002 != 0,
    }
}

#[cfg(not(unix))]
fn may_write(metadata: &std::fs::Metadata) -> bool {
    !metadata.permissions().readonly()
}

/// The real user and the groups of the process, the real group first, as
/// Linux's `/proc/self/status` names them.
#[cfg(unix)]
fn credentials() -> Option<(u32, Vec<u32>)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let ids = |field: &str| -> Option<Vec<u32>> {
        let line = status.lines().find_map(|line| line.strip_prefix(field))?;
        line.split_ascii_whitespace()
            .map(|id| id.parse().ok())
            .collect()
    };
    let user = *ids("Uid:")?.first()?;
    let mut groups = ids("Gid:")?.into_iter().take(1).collect::<Vec<u32>>();
    groups.extend(ids("Groups:").unwrap_or_default());
    Some((user, groups))
}

/// Whether a file name ends in one of [`EXTENSIONS`], in any case.
fn has_extension(name: &[u8]) -> bool {
    name.iter()
        .rposition(|&byte| byte == b'.')
        .and_then(|dot| name.get(dot + 1..))
        .is_some_and(|extension| {
            EXTENSIONS
                .iter()
                .any(|wanted| extension.eq_ignore_ascii_case(wanted))
        })
}

/// A link's name as read: its hash, whether it names a CRL, and its number.
type LinkRead = (u32, bool, u16);

/// The new and old hashes of the subject or issuer of a file's one
/// certificate or CRL.
type ObjectHashes = (u32, u32);

/// What `rehash` reads of one entry of a folder, for the fuzz target: the
/// hash, whether it is a CRL's, and the number a link named `name` gives,
/// and the new and old hashes of the subject or issuer of the one
/// certificate or CRL a file holding `text` holds.
pub fn read_entry(name: &[u8], text: &[u8]) -> (Option<LinkRead>, Option<ObjectHashes>) {
    let link = link_name(name).map(|(hash, kind, number)| (hash, kind == Kind::Crl, number));
    let object = match read_object(text) {
        Read::One((_, subject, _)) => Some((subject_hash(&subject), old_name_hash(&subject))),
        Read::NotOne | Read::Broken => None,
    };
    (link, object)
}

/// The hash, kind, and number a link's name gives: eight hex digits in any
/// case, a dot, `r` or `R` for a CRL, then what C's `strtoul` reads whole
/// in base 10, empty included, kept as 16 bits.
fn link_name(name: &[u8]) -> Option<(u32, Kind, u16)> {
    let hex = name.get(..8)?;
    if !hex.iter().all(u8::is_ascii_hexdigit) || name.get(8) != Some(&b'.') {
        return None;
    }
    let hash = u32::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
    let rest = name.get(9..)?;
    let (kind, number) = match rest.first() {
        Some(b'r' | b'R') => (Kind::Crl, rest.get(1..)?),
        _ => (Kind::Certificate, rest),
    };
    Some((hash, kind, strtoul_whole(number)? as u16))
}

/// C's `strtoul` in base 10 when it reads all of `text`: white space, a
/// sign, then digits, or nothing at all. Past 64 bits it is `u64::MAX`,
/// and a negative number wraps around 2^64.
fn strtoul_whole(text: &[u8]) -> Option<u64> {
    if text.is_empty() {
        return Some(0);
    }
    let start = text
        .iter()
        .position(|byte| !b" \t\n\x0b\x0c\r".contains(byte))?;
    let rest = text.get(start..)?;
    let (negative, digits) = match rest.first() {
        Some(b'-') => (true, rest.get(1..)?),
        Some(b'+') => (false, rest.get(1..)?),
        _ => (false, rest),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = digits.iter().try_fold(0u64, |value, &digit| {
        value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(digit - b'0')))
    });
    Some(match value {
        None => u64::MAX,
        Some(value) if negative => value.wrapping_neg(),
        Some(value) => value,
    })
}

/// The labels of the blocks that hold certificates and CRLs.
const OBJECT_LABELS: [&str; 4] = [
    "CERTIFICATE",
    "X509 CERTIFICATE",
    "TRUSTED CERTIFICATE",
    "X509 CRL",
];

/// What a file holds.
enum Read {
    /// One certificate or CRL: its kind, the name it is hashed by, and the
    /// SHA-1 fingerprint of its DER.
    One((Kind, Name, [u8; 20])),
    /// Some other number of certificates and CRLs.
    NotOne,
    /// PEM, a certificate, a CRL, or a private key that does not decode.
    Broken,
}

/// Reads a file as the oracle does: every PEM block must decode, every
/// certificate and CRL block must hold one, and so must every private key
/// block not encrypted.
fn read_object(text: &[u8]) -> Read {
    let text = without_headers(text);
    let Ok(blocks) = oxi_ssl::pem::decode_all(&text) else {
        return Read::Broken;
    };
    if blocks
        .iter()
        .any(|block| is_private_key(block.label()) && !private_key_decodes(block))
    {
        return Read::Broken;
    }
    let Ok(certificates) = Certificate::from_pem_all(&text) else {
        return Read::Broken;
    };
    let mut crls = Vec::new();
    for block in blocks.iter().filter(|block| block.label() == "X509 CRL") {
        match CertificateRevocationList::from_der(block.contents()) {
            Ok(crl) => crls.push(crl),
            Err(_) => return Read::Broken,
        }
    }
    match (certificates.as_slice(), crls.as_slice()) {
        ([certificate], []) => Read::One((
            Kind::Certificate,
            certificate.subject().clone(),
            Sha1::digest(certificate.to_der()),
        )),
        ([], [crl]) => Read::One((Kind::Crl, crl.issuer().clone(), Sha1::digest(crl.to_der()))),
        _ => Read::NotOne,
    }
}

/// Whether a label names an unencrypted private key, which the oracle
/// decodes: `PRIVATE KEY`, or any label ending in ` PRIVATE KEY` but
/// `ENCRYPTED PRIVATE KEY`.
fn is_private_key(label: &str) -> bool {
    label == "PRIVATE KEY" || (label.ends_with(" PRIVATE KEY") && label != "ENCRYPTED PRIVATE KEY")
}

/// Whether a private key block holds what the oracle decodes under its
/// label: a SEQUENCE that starts with an INTEGER, as PKCS #8, PKCS #1,
/// SEC 1, and DSA keys do; under `RSA PRIVATE KEY` a PKCS #8 key must
/// name rsaEncryption, and under `EC PRIVATE KEY` id-ecPublicKey.
fn private_key_decodes(block: &oxi_ssl::pem::Pem) -> bool {
    use oxi_ssl::asn1::{ObjectIdentifier, Reader, Tag};
    const RSA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.1");
    const EC: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.10045.2.1");
    let mut outer = Reader::new(block.contents());
    let Ok(mut key) = outer.read_sequence() else {
        return false;
    };
    if !outer.is_empty() || key.peek_tag() != Ok(Some(Tag::INTEGER)) {
        return false;
    }
    let _ = key.read_element();
    let algorithm = key
        .read_sequence()
        .ok()
        .and_then(|mut algorithm| algorithm.read::<ObjectIdentifier>().ok());
    match (block.label(), algorithm) {
        ("RSA PRIVATE KEY", Some(oid)) => oid == RSA,
        ("EC PRIVATE KEY", Some(oid)) => oid == EC,
        _ => true,
    }
}

/// `text` as the oracle's PEM reader sees it: a private key block with
/// RFC 1421 encryption headers, which it keeps encrypted and does not
/// decode, dropped, and the headers of any block that holds no
/// certificate, CRL, or private key, which it reads past, removed through
/// the blank line after them. Headers in the others break the file.
fn without_headers(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut lines = text.split_inclusive(|&byte| byte == b'\n').peekable();
    while let Some(line) = lines.next() {
        out.extend_from_slice(line);
        let label = line
            .trim_ascii_end()
            .strip_prefix(b"-----BEGIN ")
            .and_then(|rest| rest.strip_suffix(b"-----"))
            .and_then(|label| std::str::from_utf8(label).ok());
        let Some(label) = label else {
            continue;
        };
        if !lines.peek().is_some_and(|next| next.contains(&b':')) {
            continue;
        }
        let headers: Vec<&[u8]> = lines
            .clone()
            .take_while(|line| !line.trim_ascii().is_empty() && !line.starts_with(b"-----"))
            .collect();
        if !is_private_key(label) {
            if !OBJECT_LABELS.contains(&label) {
                lines.nth(headers.len());
            }
            continue;
        }
        let encrypted = headers
            .first()
            .is_some_and(|first| first.starts_with(b"Proc-Type: 4,ENCRYPTED"))
            && headers.iter().any(|line| line.starts_with(b"DEK-Info:"));
        if encrypted {
            out.truncate(out.len() - line.len());
            for skipped in lines.by_ref() {
                if skipped.starts_with(b"-----") {
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Kind, has_extension, link_name};

    #[test]
    fn link_names_are_read_as_strtoul_reads_them() {
        let read = |name: &str| link_name(name.as_bytes());
        assert_eq!(read("c974488b.0"), Some((0xc974488b, Kind::Certificate, 0)));
        assert_eq!(read("ABCDEF01.r3"), Some((0xabcdef01, Kind::Crl, 3)));
        assert_eq!(read("00000001.R0"), Some((1, Kind::Crl, 0)));
        assert_eq!(read("00000001."), Some((1, Kind::Certificate, 0)));
        assert_eq!(read("00000001.r"), Some((1, Kind::Crl, 0)));
        assert_eq!(read("00000001.01"), Some((1, Kind::Certificate, 1)));
        assert_eq!(read("00000001.+1"), Some((1, Kind::Certificate, 1)));
        assert_eq!(read("00000001.-1"), Some((1, Kind::Certificate, 65535)));
        assert_eq!(
            read("00000001.123456789012"),
            Some((1, Kind::Certificate, 6676))
        );
        assert_eq!(
            read("00000001.99999999999999999999"),
            Some((1, Kind::Certificate, 65535))
        );
        for name in [
            "0000000g.0",
            "00000001.0x",
            "abcdef0.0",
            "abcdef012.0",
            "00000001.+",
        ] {
            assert_eq!(read(name), None, "{name}");
        }
    }

    #[test]
    fn extensions_are_matched_without_case() {
        for name in ["a.pem", "b.CRT", "c.cEr", ".crl", ".pem"] {
            assert!(has_extension(name.as_bytes()), "{name}");
        }
        for name in ["pem", "a.pem.bak", "a.der", "a"] {
            assert!(!has_extension(name.as_bytes()), "{name}");
        }
    }
}
