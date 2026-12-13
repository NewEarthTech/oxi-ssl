//! X.509 v3 extensions from a configuration section (x509v3_config(5)),
//! each built as the DER OpenSSL 4.1.1 builds from the same line.
//!
//! A section's lines become extensions in order, but for one swap the
//! oracle makes: an authorityKeyIdentifier line before the
//! subjectKeyIdentifier line trades places with it, so the key
//! identifier exists when the authority's is taken from it. Every name is
//! an extension's short name, or any object for the `DER:` and `ASN1:`
//! forms. Building runs twice, as the oracle's does: once with no
//! certificate ([`Build::Check`]), where a line that does not parse is
//! "checking" error, and once with the certificate's context, where a
//! line that cannot be met (`keyid:always` with no key identifier) is an
//! "adding" error.

use std::cell::Cell;

use oxi_ssl::asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl::x509::name::object_by_name;
use oxi_ssl::x509::{Extension, Name, SubjectKeyIdentifier};

use crate::config::{Config, Section};
use crate::dn;

/// The issuer a certificate is built for.
#[derive(Clone, Debug)]
pub struct Issuer {
    /// The issuer certificate's own issuer, which `issuer` in an
    /// authorityKeyIdentifier names.
    pub issuer_name: Name,
    /// The issuer certificate's serial number, as INTEGER contents.
    pub serial: Vec<u8>,
    /// The issuer certificate's subjectKeyIdentifier value, when it has one.
    pub key_id: Option<Vec<u8>>,
    /// The issuer certificate's subjectAltName names, as GeneralNames
    /// contents.
    pub alt_names: Option<Vec<u8>>,
}

/// Whose key signs the certificate a build is for, which settles what an
/// authorityKeyIdentifier can name.
#[derive(Clone, Debug)]
pub enum Signer {
    /// The subject's own key: a self-signed certificate, or a request.
    Subject,
    /// Another key, with no certificate of its own (`req -x509 -in` with
    /// `-key`, `x509 -force_pubkey`): its SubjectPublicKeyInfo. `keyid`
    /// takes that key's identifier, and `issuer` has no certificate to name.
    Key(Vec<u8>),
    /// The key of an issuer certificate.
    Issuer(Issuer),
}

/// What a build knows of the certificate it builds for.
pub struct Context {
    /// The subject, which `email:move` takes addresses out of.
    pub subject: Name,
    /// The subject's SubjectPublicKeyInfo.
    pub subject_key: Vec<u8>,
    /// The certificate's serial number, as INTEGER contents.
    pub serial: Vec<u8>,
    /// Whose key signs.
    pub signer: Signer,
}

/// Which pass of a build this is.
pub enum Build<'c> {
    /// The oracle's check before it has a certificate: lines parse, and
    /// what needs the certificate is assumed met.
    Check,
    /// The real build.
    Add(&'c mut Context),
}

/// Why a section did not build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtError {
    /// A line that does not parse, or a section that is not there.
    Check,
    /// A line the certificate cannot meet.
    Add,
}

type Result<T> = core::result::Result<T, ExtError>;

/// The items of a name-value list: each name, and its value when it has one.
type Items = Vec<(Vec<u8>, Option<Vec<u8>>)>;

/// The extensions of section `section` of `config`, built onto `built`,
/// the extensions made before it: the request's, an earlier section's, or
/// the certificate's being signed again. A line replaces any extension of
/// its object, the new one going last, and a line that adds none (`none`,
/// or a key identifier there is none of) removes it, as the oracle's lines
/// do to what the certificate or request already holds.
///
/// # Errors
///
/// [`ExtError::Check`] for a missing section or a line that does not
/// parse, [`ExtError::Add`] for one the context cannot meet.
pub fn build(
    config: &Config,
    section: &[u8],
    mut pass: Build<'_>,
    mut built: Vec<Extension>,
) -> Result<Vec<Extension>> {
    let section = config.section(section).ok_or(ExtError::Check)?;
    let mut lines: Vec<&(Vec<u8>, Vec<u8>)> = section.values().iter().collect();
    let position = |name: &[u8]| lines.iter().position(|(key, _)| key == name);
    if let (Some(akid), Some(skid)) = (
        position(b"authorityKeyIdentifier"),
        position(b"subjectKeyIdentifier"),
    ) && akid < skid
    {
        lines.swap(akid, skid);
    }
    let budget = Cell::new(MAX_GENERATED);
    for (name, value) in lines {
        let input = Input {
            config,
            value,
            built: &built,
            budget: &budget,
        };
        let (oid, made) = line(&input, name, &mut pass)?;
        built.retain(|other| *other.oid() != oid);
        if let Some((critical, der)) = made {
            built.push(Extension::new(oid, critical, der).map_err(|_| ExtError::Add)?);
        }
    }
    Ok(built)
}

/// What one line builds: its object, and its criticality and value, or
/// `None` for a line that adds no extension (`none`, or a key identifier
/// there is none of).
type Line = (ObjectIdentifier, Option<(bool, Vec<u8>)>);

/// One line of a section.
fn line(input: &Input<'_>, name: &[u8], pass: &mut Build<'_>) -> Result<Line> {
    let value = input.value;
    let (critical, value) = match value.strip_prefix(b"critical,") {
        Some(rest) => (true, &rest[skip_spaces(rest, 0)..]),
        None => (false, value),
    };
    let raw = if let Some(hex) = value.strip_prefix(b"DER:") {
        Some(hex_string(hex)?)
    } else if let Some(generator) = value.strip_prefix(b"ASN1:") {
        Some(generate(input.config, generator, input.budget)?)
    } else {
        None
    };
    let kind = KINDS.iter().find(|kind| kind.name.as_bytes() == name);
    if let Some(der) = raw {
        let oid = match kind {
            Some(kind) => kind.oid.parse().map_err(|_| ExtError::Check)?,
            None => object(name).ok_or(ExtError::Check)?,
        };
        return Ok((oid, Some((critical, der))));
    }
    let kind = kind.ok_or(ExtError::Check)?;
    let der = (kind.build)(&Input { value, ..*input }, pass)?;
    let oid = kind.oid.parse().map_err(|_| ExtError::Check)?;
    Ok((oid, der.map(|der| (critical, der))))
}

/// What one extension's builder reads.
#[derive(Clone, Copy)]
struct Input<'a> {
    config: &'a Config,
    value: &'a [u8],
    built: &'a [Extension],
    /// What is left of the work the section's `ASN1:` generators may do.
    budget: &'a Cell<usize>,
}

type Builder = fn(&Input<'_>, &mut Build<'_>) -> Result<Option<Vec<u8>>>;

/// An extension the configuration names: its short name, its identifier,
/// and how its value is built.
struct Kind {
    name: &'static str,
    oid: &'static str,
    build: Builder,
}

const KINDS: [Kind; 26] = [
    kind("basicConstraints", "2.5.29.19", basic_constraints),
    kind("keyUsage", "2.5.29.15", key_usage),
    kind("extendedKeyUsage", "2.5.29.37", extended_key_usage),
    kind("subjectKeyIdentifier", "2.5.29.14", subject_key_identifier),
    kind(
        "authorityKeyIdentifier",
        "2.5.29.35",
        authority_key_identifier,
    ),
    kind("subjectAltName", "2.5.29.17", subject_alt_name),
    kind("issuerAltName", "2.5.29.18", issuer_alt_name),
    kind("authorityInfoAccess", "1.3.6.1.5.5.7.1.1", access),
    kind("subjectInfoAccess", "1.3.6.1.5.5.7.1.11", access),
    kind("crlDistributionPoints", "2.5.29.31", distribution_points),
    kind("freshestCRL", "2.5.29.46", distribution_points),
    kind("certificatePolicies", "2.5.29.32", certificate_policies),
    kind("policyConstraints", "2.5.29.36", policy_constraints),
    kind("inhibitAnyPolicy", "2.5.29.54", inhibit_any_policy),
    kind("nameConstraints", "2.5.29.30", name_constraints),
    kind("policyMappings", "2.5.29.33", policy_mappings),
    kind("nsComment", "2.16.840.1.113730.1.13", ia5),
    kind("nsBaseUrl", "2.16.840.1.113730.1.2", ia5),
    kind("nsRevocationUrl", "2.16.840.1.113730.1.3", ia5),
    kind("nsCaRevocationUrl", "2.16.840.1.113730.1.4", ia5),
    kind("nsRenewalUrl", "2.16.840.1.113730.1.7", ia5),
    kind("nsCaPolicyUrl", "2.16.840.1.113730.1.8", ia5),
    kind("nsSslServerName", "2.16.840.1.113730.1.12", ia5),
    kind("nsCertType", "2.16.840.1.113730.1.1", ns_cert_type),
    kind("noCheck", "1.3.6.1.5.5.7.48.1.5", no_check),
    kind("tlsfeature", "1.3.6.1.5.5.7.1.24", tls_feature),
];

const fn kind(name: &'static str, oid: &'static str, build: Builder) -> Kind {
    Kind { name, oid, build }
}

/// C's `isspace` in the C locale.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn skip_spaces(text: &[u8], mut at: usize) -> usize {
    while text.get(at).is_some_and(|&byte| is_space(byte)) {
        at += 1;
    }
    at
}

fn trim(text: &[u8]) -> &[u8] {
    let start = skip_spaces(text, 0);
    let end = text
        .iter()
        .rposition(|&byte| !is_space(byte))
        .map_or(start, |last| last + 1);
    &text[start..end.max(start)]
}

/// An object named by short name, long name or number, as OpenSSL 4.1.1
/// reads one wherever it takes an object's text: a name as written, or a
/// number read by `dotted`.
pub fn object(text: &[u8]) -> Option<ObjectIdentifier> {
    let text = std::str::from_utf8(text).ok()?;
    object_by_name(text).or_else(|| dotted(text)?.parse().ok())
}

/// `text` as arcs in canonical dotted form, read as the oracle reads a
/// number (docs/research/cli-utils.md): a dot or a space separates arcs,
/// one at the very end is dropped, an empty arc is 0, and arcs after the
/// first may have leading zeros. The rest of what the arcs must be, a first
/// of the one digit 0, 1 or 2, at least two of them, and a second below 40
/// under 0 and 1, is left to the strict parse of the result.
pub(crate) fn dotted(text: &str) -> Option<String> {
    let separator = |c: char| c == '.' || c == ' ';
    let text = text.strip_suffix(separator).unwrap_or(text);
    let mut arcs = text.split(separator);
    let mut out = arcs.next()?.to_string();
    for arc in arcs {
        if !arc.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let digits = arc.trim_start_matches('0');
        out.push('.');
        out.push_str(if digits.is_empty() { "0" } else { digits });
    }
    Some(out)
}

/// Whether `value` is a time the generator takes, as OpenSSL 4.1.1 checks
/// one (docs/research/cli-utils.md): the year in `year_digits` digits (2
/// for UTCTime, whose years 50 to 99 are 1950 to 1999 and the rest 2000 to
/// 2049; 4 for GeneralizedTime), then the month, day, hour and minute, each
/// in its range and the day within its month of that year; seconds below
/// 60, which only an offset may follow without; for GeneralizedTime alone,
/// a fraction of at least one digit after a dot after the seconds; and `Z`,
/// or `+` or `-` and an offset of at most 12 hours and 59 minutes.
fn is_time(value: &[u8], year_digits: usize) -> bool {
    let digits = |at: usize, len: usize| -> Option<u32> {
        value
            .get(at..at + len)?
            .iter()
            .try_fold(0, |number, &digit| {
                digit
                    .is_ascii_digit()
                    .then(|| number * 10 + u32::from(digit - b'0'))
            })
    };
    let at = year_digits;
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute)) = (
        digits(0, at),
        digits(at, 2),
        digits(at + 2, 2),
        digits(at + 4, 2),
        digits(at + 6, 2),
    ) else {
        return false;
    };
    let year = match (year_digits, year) {
        (2, 50..) => 1900 + year,
        (2, _) => 2000 + year,
        _ => year,
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let seconds = digits(at + 8, 2);
    let mut end = at + 8 + if seconds.is_some() { 2 } else { 0 };
    if year_digits == 4 && seconds.is_some() && value.get(end) == Some(&b'.') {
        let fraction = value[end + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if fraction == 0 {
            return false;
        }
        end += 1 + fraction;
    }
    let zone = match &value[end..] {
        b"Z" => seconds.is_some(),
        [b'+' | b'-', offset @ ..] if offset.len() == 4 => {
            let offset = end + 1;
            digits(offset, 2).is_some_and(|hours| hours <= 12)
                && digits(offset + 2, 2).is_some_and(|minutes| minutes <= 59)
        }
        _ => false,
    };
    zone && (1..=12).contains(&month)
        && (1..=days).contains(&day)
        && hour <= 23
        && minute <= 59
        && seconds.is_none_or(|seconds| seconds <= 59)
}

/// A name-value list (OpenSSL's `X509V3_parse_list`): items split at
/// commas, each `name` or `name:value`, the first colon ending the name,
/// and each name and value stripped by [`strip`]. A CR or LF ends the
/// scan, so the item it falls in runs to the end of the text, commas and
/// colons included.
fn parse_list(text: &[u8]) -> Result<Items> {
    let scanned = text
        .iter()
        .position(|&byte| matches!(byte, b'\r' | b'\n'))
        .unwrap_or(text.len());
    let mut items = Vec::new();
    let mut name = None;
    let mut start = 0;
    for (at, &byte) in text[..scanned].iter().enumerate() {
        let piece = &text[start..at];
        match (name.take(), byte) {
            (None, b':') => name = Some(strip(piece)?.to_vec()),
            (None, b',') => items.push((strip(piece)?.to_vec(), None)),
            (Some(named), b',') => items.push((named, Some(strip(piece)?.to_vec()))),
            (named, _) => {
                name = named;
                continue;
            }
        }
        start = at + 1;
    }
    let rest = strip(&text[start..])?.to_vec();
    items.push(match name {
        Some(name) => (name, Some(rest)),
        None => (rest, None),
    });
    Ok(items)
}

/// A list item's name or value as the oracle strips it: white space off
/// its start, then off its end back to its second byte, so a value whose
/// only byte that is not white space is its first keeps the white space
/// after it.
fn strip(text: &[u8]) -> Result<&[u8]> {
    let text = &text[skip_spaces(text, 0)..];
    match text.iter().rposition(|&byte| !is_space(byte)) {
        None => Err(ExtError::Check),
        Some(0) => Ok(text),
        Some(last) => Ok(&text[..=last]),
    }
}

/// The items of a multi-valued extension: a section's lines for
/// `@section`, else the comma list.
fn values(input: &Input<'_>) -> Result<Items> {
    match input.value.strip_prefix(b"@") {
        Some(section) => Ok(section_values(input.config, section)?
            .values()
            .iter()
            .map(|(name, value)| (name.clone(), Some(value.clone())))
            .collect()),
        None => parse_list(input.value),
    }
}

fn section_values<'c>(config: &'c Config, name: &[u8]) -> Result<&'c Section> {
    config.section(name).ok_or(ExtError::Check)
}

/// `TRUE`, `true`, `Y`, `y`, `YES`, `yes` and their `FALSE` forms.
fn boolean(value: Option<&[u8]>) -> Result<bool> {
    match value {
        Some(b"TRUE" | b"true" | b"Y" | b"y" | b"YES" | b"yes") => Ok(true),
        Some(b"FALSE" | b"false" | b"N" | b"n" | b"NO" | b"no") => Ok(false),
        _ => Err(ExtError::Check),
    }
}

/// An INTEGER's DER contents from `-12`, `0x1f` or `-0x1f` (OpenSSL's
/// `s2i_ASN1_INTEGER`), any size.
fn integer(text: &[u8]) -> Result<Vec<u8>> {
    let (negative, digits) = match text.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = match digits
        .strip_prefix(b"0x")
        .or_else(|| digits.strip_prefix(b"0X"))
    {
        Some(hex) => (16u32, hex),
        None => (10, digits),
    };
    if digits.is_empty() {
        return Err(ExtError::Check);
    }
    let mut magnitude: Vec<u8> = vec![0];
    for &digit in digits {
        let value = char::from(digit).to_digit(radix).ok_or(ExtError::Check)?;
        let mut carry = value;
        for byte in magnitude.iter_mut().rev() {
            let product = u32::from(*byte) * radix + carry;
            *byte = (product & 0xff) as u8;
            carry = product >> 8;
        }
        while carry > 0 {
            magnitude.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    Ok(twos_complement(&magnitude, negative))
}

/// The minimal two's complement contents of a magnitude and sign.
fn twos_complement(magnitude: &[u8], negative: bool) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(magnitude.len());
    let magnitude = &magnitude[start..];
    if magnitude.is_empty() {
        return vec![0];
    }
    let mut out = vec![0];
    out.extend_from_slice(magnitude);
    if negative {
        for byte in &mut out {
            *byte = !*byte;
        }
        for byte in out.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        while out.len() > 1 && out[0] == 0xff && out[1] & 0x80 != 0 {
            out.remove(0);
        }
    } else {
        while out.len() > 1 && out[0] == 0 && out[1] & 0x80 == 0 {
            out.remove(0);
        }
    }
    out
}

/// Hex digits in pairs, any `:` skipped (OpenSSL's `OPENSSL_hexstr2buf`).
fn hex_string(text: &[u8]) -> Result<Vec<u8>> {
    let digits: Vec<u8> = text.iter().copied().filter(|&byte| byte != b':').collect();
    if digits.len() < 2 || !digits.len().is_multiple_of(2) {
        return Err(ExtError::Check);
    }
    digits
        .chunks(2)
        .map(|pair| {
            let high = char::from(pair[0]).to_digit(16);
            let low = char::from(pair[1]).to_digit(16);
            match (high, low) {
                (Some(high), Some(low)) => Ok((high * 16 + low) as u8),
                _ => Err(ExtError::Check),
            }
        })
        .collect()
}

fn element(tag: Tag, contents: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(tag, contents);
    writer.into_vec()
}

fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    element(Tag::SEQUENCE, &items.concat())
}

fn oid_der(oid: &ObjectIdentifier) -> Vec<u8> {
    element(Tag::OBJECT_IDENTIFIER, oid.as_bytes())
}

fn basic_constraints(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut ca = None;
    let mut path_len = None;
    for (name, value) in values(input)? {
        match name.as_slice() {
            // An item's value keeps the white space before its comma, which
            // the oracle's boolean takes but for a carriage return.
            b"CA" if ca.is_none() => {
                let value = value.as_deref().map(|value| {
                    let end = value
                        .iter()
                        .rposition(|&byte| !matches!(byte, b' ' | b'\t' | 0x0b | 0x0c))
                        .map_or(0, |last| last + 1);
                    &value[..end]
                });
                ca = Some(boolean(value)?);
            }
            b"pathlen" if path_len.is_none() => {
                path_len = Some(integer(value.as_deref().ok_or(ExtError::Check)?)?);
            }
            _ => return Err(ExtError::Check),
        }
    }
    let mut fields = Vec::new();
    if ca == Some(true) {
        fields.push(vec![0x01, 0x01, 0xff]);
    }
    if let Some(path_len) = path_len {
        fields.push(element(Tag::INTEGER, &path_len));
    }
    Ok(Some(sequence(&fields)))
}

/// A named-bit list: each item's name, a bit's short or long name.
fn bit_list(items: &Items, bits: &[(&str, &str)]) -> Result<Vec<u8>> {
    let mut set = [0u8; 2];
    let mut highest = None;
    for (name, _) in items {
        let bit = bits
            .iter()
            .position(|(short, long)| short.as_bytes() == name || long.as_bytes() == name)
            .ok_or(ExtError::Check)?;
        set[bit / 8] |= 0x80 >> (bit % 8);
        highest = highest.max(Some(bit));
    }
    Ok(named_bits(&set, highest))
}

/// A BIT STRING of named bits, its trailing zero bits dropped (X.690 11.2.2).
fn named_bits(set: &[u8], highest: Option<usize>) -> Vec<u8> {
    let Some(highest) = highest else {
        return element(Tag::BIT_STRING, &[0]);
    };
    let bytes = highest / 8 + 1;
    let last = set[bytes - 1];
    let unused = last.trailing_zeros().min(7) as u8;
    let mut contents = vec![unused];
    contents.extend_from_slice(&set[..bytes]);
    element(Tag::BIT_STRING, &contents)
}

const KEY_USAGE_BITS: [(&str, &str); 9] = [
    ("digitalSignature", "Digital Signature"),
    ("nonRepudiation", "Non Repudiation"),
    ("keyEncipherment", "Key Encipherment"),
    ("dataEncipherment", "Data Encipherment"),
    ("keyAgreement", "Key Agreement"),
    ("keyCertSign", "Certificate Sign"),
    ("cRLSign", "CRL Sign"),
    ("encipherOnly", "Encipher Only"),
    ("decipherOnly", "Decipher Only"),
];

fn key_usage(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let items: Vec<_> = values(input)?
        .into_iter()
        .map(|(name, value)| match name.as_slice() {
            b"contentCommitment" => (b"nonRepudiation".to_vec(), value),
            _ => (name, value),
        })
        .collect();
    bit_list(&items, &KEY_USAGE_BITS).map(Some)
}

const NS_CERT_TYPE_BITS: [(&str, &str); 8] = [
    ("client", "SSL Client"),
    ("server", "SSL Server"),
    ("email", "S/MIME"),
    ("objsign", "Object Signing"),
    ("reserved", "Unused"),
    ("sslCA", "SSL CA"),
    ("emailCA", "S/MIME CA"),
    ("objCA", "Object Signing CA"),
];

fn ns_cert_type(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    bit_list(&values(input)?, &NS_CERT_TYPE_BITS).map(Some)
}

const REASON_BITS: [(&str, &str); 9] = [
    ("unused", "Unused"),
    ("keyCompromise", "Key Compromise"),
    ("CACompromise", "CA Compromise"),
    ("affiliationChanged", "Affiliation Changed"),
    ("superseded", "Superseded"),
    ("cessationOfOperation", "Cessation Of Operation"),
    ("certificateHold", "Certificate Hold"),
    ("privilegeWithdrawn", "Privilege Withdrawn"),
    ("AACompromise", "AA Compromise"),
];

fn extended_key_usage(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut list = Vec::new();
    for (name, value) in values(input)? {
        let text = value.unwrap_or(name);
        list.push(oid_der(&object(&text).ok_or(ExtError::Check)?));
    }
    Ok(Some(sequence(&list)))
}

fn subject_key_identifier(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    match input.value {
        b"none" => Ok(None),
        b"hash" => match pass {
            Build::Check => Ok(Some(element(Tag::OCTET_STRING, &[]))),
            Build::Add(context) => {
                let id = SubjectKeyIdentifier::from_spki(&context.subject_key)
                    .map_err(|_| ExtError::Add)?;
                Ok(Some(element(Tag::OCTET_STRING, &id.0)))
            }
        },
        hex => Ok(Some(element(Tag::OCTET_STRING, &hex_string(hex)?))),
    }
}

/// How an authorityKeyIdentifier keyword is qualified.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Qualifier {
    Plain,
    Always,
    NonSelfSigned,
}

fn authority_key_identifier(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let items = values(input)?;
    if items.len() == 1 && items[0].0 == b"none" && items[0].1.is_none() {
        return Ok(None);
    }
    let mut keyid = None;
    let mut issuer = None;
    for (name, value) in &items {
        let qualifier = match value.as_deref() {
            None => Qualifier::Plain,
            Some(b"always") => Qualifier::Always,
            Some(b"nonss") => Qualifier::NonSelfSigned,
            Some(_) => return Err(ExtError::Check),
        };
        let slot = match name.as_slice() {
            b"keyid" => &mut keyid,
            b"issuer" => &mut issuer,
            _ => return Err(ExtError::Check),
        };
        if slot.replace(qualifier).is_some() {
            return Err(ExtError::Check);
        }
    }
    let Build::Add(context) = pass else {
        return Ok(Some(sequence(&[])));
    };
    let self_signed = matches!(context.signer, Signer::Subject);
    let skip = |qualifier: Option<Qualifier>| {
        qualifier.filter(|&q| !(q == Qualifier::NonSelfSigned && self_signed))
    };
    let keyid = skip(keyid);
    let issuer_wanted = skip(issuer);
    let (own_id, issuer_fields) = match &context.signer {
        Signer::Subject => (
            input
                .built
                .iter()
                .find(|extension| extension.oid().to_string() == "2.5.29.14")
                .and_then(|extension| {
                    oxi_ssl::asn1::Reader::new(extension.value())
                        .read_element()
                        .ok()
                        .map(|element| element.contents().to_vec())
                }),
            Some((context.subject.to_der(), context.serial.clone())),
        ),
        Signer::Key(spki) => (
            SubjectKeyIdentifier::from_spki(spki).ok().map(|id| id.0),
            None,
        ),
        Signer::Issuer(issuer) => (
            issuer.key_id.clone(),
            Some((issuer.issuer_name.to_der(), issuer.serial.clone())),
        ),
    };
    let key_id = match keyid {
        None => None,
        Some(qualifier) => {
            if own_id.is_none() && qualifier == Qualifier::Always {
                return Err(ExtError::Add);
            }
            own_id
        }
    };
    let with_issuer = match issuer_wanted {
        Some(Qualifier::Always) if issuer_fields.is_none() => return Err(ExtError::Add),
        Some(Qualifier::Always) => true,
        Some(_) => key_id.is_none(),
        None => false,
    };
    let mut fields = Vec::new();
    if let Some(id) = &key_id {
        fields.push(element(Tag::context(0), id));
    }
    if with_issuer && let Some((name, serial)) = issuer_fields {
        let directory = element(Tag::context_constructed(4), &name);
        fields.push(element(Tag::context_constructed(1), &directory));
        fields.push(element(Tag::context(2), &serial));
    }
    if fields.is_empty() {
        return Ok(None);
    }
    Ok(Some(sequence(&fields)))
}

/// Where a GeneralName is written, which settles the forms it takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NameUse {
    /// subjectAltName: `email:copy` and `email:move`.
    Subject,
    /// issuerAltName: `issuer:copy`.
    Issuer,
    /// A name constraint: `IP` with a mask.
    Constraint,
    /// Anywhere else.
    Plain,
}

/// The GeneralNames one item gives: one name, or the copies `copy`
/// makes, as DER.
fn general_names_of(
    input: &Input<'_>,
    name: &[u8],
    value: Option<&[u8]>,
    use_: NameUse,
    pass: &mut Build<'_>,
) -> Result<Vec<Vec<u8>>> {
    let kind = name.split(|&byte| byte == b'.').next().unwrap_or_default();
    let value = value.ok_or(ExtError::Check)?;
    let ia5 = |number: u32| Ok(vec![element(Tag::context(number), value)]);
    match kind {
        b"email" if use_ == NameUse::Subject && (value == b"copy" || value == b"move") => {
            let Build::Add(context) = pass else {
                return Ok(Vec::new());
            };
            let email = oxi_ssl::x509::name::attribute::EMAIL_ADDRESS;
            let found: Vec<Vec<u8>> = context
                .subject
                .attributes()
                .filter(|attribute| *attribute.oid() == email)
                .filter_map(|attribute| attribute.value().as_str())
                .map(|text| element(Tag::context(1), text.as_bytes()))
                .collect();
            // The oracle cannot take an address out of the subject it is
            // building, so `move` with an address to move fails.
            if value == b"move" && !found.is_empty() {
                return Err(ExtError::Add);
            }
            Ok(found)
        }
        b"issuer" if use_ == NameUse::Issuer => {
            if value != b"copy" {
                return Err(ExtError::Check);
            }
            let Build::Add(context) = pass else {
                return Ok(Vec::new());
            };
            let Signer::Issuer(Issuer {
                alt_names: Some(names),
                ..
            }) = &context.signer
            else {
                return Ok(Vec::new());
            };
            let mut reader = oxi_ssl::asn1::Reader::new(names);
            let mut out = Vec::new();
            while !reader.is_empty() {
                let element = reader.read_element().map_err(|_| ExtError::Add)?;
                out.push(self::element(element.tag(), element.contents()));
            }
            Ok(out)
        }
        b"email" => ia5(1),
        b"DNS" => ia5(2),
        b"URI" => ia5(6),
        b"RID" => {
            let oid = object(value).ok_or(ExtError::Check)?;
            Ok(vec![element(Tag::context(8), oid.as_bytes())])
        }
        b"IP" => {
            let octets = if use_ == NameUse::Constraint {
                let slash = value
                    .iter()
                    .position(|&byte| byte == b'/')
                    .ok_or(ExtError::Check)?;
                let mut address = ip_address(&value[..slash]).ok_or(ExtError::Check)?;
                let mask = ip_address(&value[slash + 1..]).ok_or(ExtError::Check)?;
                if mask.len() != address.len() {
                    return Err(ExtError::Check);
                }
                address.extend(mask);
                address
            } else {
                ip_address(value).ok_or(ExtError::Check)?
            };
            Ok(vec![element(Tag::context(7), &octets)])
        }
        b"dirName" => {
            let section = section_values(input.config, value)?;
            let rdns = dn::from_section(section.values()).map_err(|_| ExtError::Check)?;
            let name = dn::name_of(rdns).ok_or(ExtError::Check)?;
            Ok(vec![element(Tag::context_constructed(4), &name.to_der())])
        }
        b"otherName" => {
            let semicolon = value
                .iter()
                .position(|&byte| byte == b';')
                .ok_or(ExtError::Check)?;
            let type_id = object(&value[..semicolon]).ok_or(ExtError::Check)?;
            let inner = generate(input.config, &value[semicolon + 1..], input.budget)?;
            let explicit = element(Tag::context_constructed(0), &inner);
            let mut contents = oid_der(&type_id);
            contents.extend(explicit);
            Ok(vec![element(Tag::context_constructed(0), &contents)])
        }
        _ => Err(ExtError::Check),
    }
}

/// An IPv4 address of four decimal parts without leading zeros, or an
/// IPv6 address with at most one `::` and an IPv4 tail.
pub fn ip_address(text: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(text).ok()?;
    if text.contains(':') {
        ipv6(text)
    } else {
        ipv4(text).map(Vec::from)
    }
}

fn ipv4(text: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    parts.next().is_none().then_some(octets)
}

fn ipv6(text: &str) -> Option<Vec<u8>> {
    let groups = |part: &str, tail: bool| -> Option<Vec<u8>> {
        if part.is_empty() {
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        let pieces: Vec<&str> = part.split(':').collect();
        for (index, piece) in pieces.iter().enumerate() {
            if tail && index + 1 == pieces.len() && piece.contains('.') {
                out.extend(ipv4(piece)?);
                continue;
            }
            if piece.is_empty() || piece.len() > 4 {
                return None;
            }
            out.extend(u16::from_str_radix(piece, 16).ok()?.to_be_bytes());
        }
        Some(out)
    };
    let octets = match text.find("::") {
        Some(at) => {
            let head = groups(&text[..at], false)?;
            let tail = groups(&text[at + 2..], true)?;
            if text[at + 2..].contains("::") || head.len() + tail.len() > 14 {
                return None;
            }
            let mut out = head;
            out.resize(16 - tail.len(), 0);
            out.extend(tail);
            out
        }
        None => groups(text, true)?,
    };
    (octets.len() == 16).then_some(octets)
}

fn alt_names(input: &Input<'_>, pass: &mut Build<'_>, use_: NameUse) -> Result<Vec<u8>> {
    let mut names = Vec::new();
    for (name, value) in values(input)? {
        names.extend(general_names_of(
            input,
            &name,
            value.as_deref(),
            use_,
            pass,
        )?);
    }
    Ok(sequence(&names))
}

fn subject_alt_name(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    alt_names(input, pass, NameUse::Subject).map(Some)
}

fn issuer_alt_name(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    alt_names(input, pass, NameUse::Issuer).map(Some)
}

fn access(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut list = Vec::new();
    for (name, value) in values(input)? {
        let semicolon = name
            .iter()
            .position(|&byte| byte == b';')
            .ok_or(ExtError::Check)?;
        let method = object(&name[..semicolon]).ok_or(ExtError::Check)?;
        let location = general_names_of(
            input,
            &name[semicolon + 1..],
            value.as_deref(),
            NameUse::Plain,
            pass,
        )?;
        let mut contents = oid_der(&method);
        contents.extend(location.concat());
        list.push(element(Tag::SEQUENCE, &contents));
    }
    Ok(Some(sequence(&list)))
}

/// GeneralNames for a distribution point field: `@section` lines, or a
/// comma list, which when it does not parse names a section too.
fn names_field(input: &Input<'_>, text: &[u8], pass: &mut Build<'_>) -> Result<Vec<u8>> {
    let items: Items = match text.strip_prefix(b"@") {
        Some(section) => section_values(input.config, section)?
            .values()
            .iter()
            .map(|(name, value)| (name.clone(), Some(value.clone())))
            .collect(),
        None => parse_list(text)?,
    };
    let mut names = Vec::new();
    for (name, value) in items {
        names.extend(general_names_of(
            input,
            &name,
            value.as_deref(),
            NameUse::Plain,
            pass,
        )?);
    }
    Ok(names.concat())
}

fn distribution_points(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut points = Vec::new();
    for (name, value) in values(input)? {
        if let Some(value) = value {
            let names = general_names_of(input, &name, Some(&value), NameUse::Plain, pass)?;
            let full = element(Tag::context_constructed(0), &names.concat());
            points.push(sequence(&[element(Tag::context_constructed(0), &full)]));
            continue;
        }
        let section = section_values(input.config, &name)?;
        let mut point_name = None;
        let mut reasons = None;
        let mut issuer = None;
        for (key, text) in section.values() {
            match key.as_slice() {
                b"fullname" | b"relativename" if point_name.is_some() => {
                    return Err(ExtError::Check);
                }
                b"fullname" => {
                    let names = names_field(input, text, pass)?;
                    point_name = Some(element(Tag::context_constructed(0), &names));
                }
                b"relativename" => {
                    let rdn = section_values(input.config, text)?;
                    let rdns = dn::from_section(rdn.values()).map_err(|_| ExtError::Check)?;
                    let [only] = rdns.as_slice() else {
                        return Err(ExtError::Check);
                    };
                    let name = dn::name_of(vec![only.clone()]).ok_or(ExtError::Check)?;
                    let der = name.to_der();
                    let set = oxi_ssl::asn1::Reader::new(&der)
                        .read_sequence()
                        .and_then(|mut rdns| rdns.read_element())
                        .map_err(|_| ExtError::Check)?;
                    point_name = Some(element(Tag::context_constructed(1), set.contents()));
                }
                b"reasons" => {
                    let bits = bit_list(&parse_list(text)?, &REASON_BITS)?;
                    reasons = Some(implicit(&bits, Tag::context(1)));
                }
                b"CRLissuer" => {
                    let names = names_field(input, text, pass)?;
                    issuer = Some(element(Tag::context_constructed(2), &names));
                }
                _ => {}
            }
        }
        let mut fields = Vec::new();
        if let Some(point_name) = point_name {
            fields.push(element(Tag::context_constructed(0), &point_name));
        }
        fields.extend(reasons);
        fields.extend(issuer);
        points.push(sequence(&fields));
    }
    Ok(Some(sequence(&points)))
}

/// `der` with its tag replaced by `tag`.
fn implicit(der: &[u8], tag: Tag) -> Vec<u8> {
    let contents = oxi_ssl::asn1::Reader::new(der)
        .read_element()
        .map(|element| element.contents().to_vec())
        .unwrap_or_default();
    element(tag, &contents)
}

fn certificate_policies(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut ia5org = false;
    let mut policies = Vec::new();
    for (item, value) in parse_list(input.value)? {
        if value.is_some() {
            return Err(ExtError::Check);
        }
        let item = item.as_slice();
        if item == b"ia5org" {
            ia5org = true;
        } else if let Some(section) = item.strip_prefix(b"@") {
            let section = section_values(input.config, section)?;
            policies.push(policy_section(input.config, section, ia5org)?);
        } else {
            let oid = object(item).ok_or(ExtError::Check)?;
            policies.push(sequence(&[oid_der(&oid)]));
        }
    }
    Ok(Some(sequence(&policies)))
}

fn policy_section(config: &Config, section: &Section, ia5org: bool) -> Result<Vec<u8>> {
    let mut policy = None;
    let mut qualifiers = Vec::new();
    for (name, value) in section.values() {
        if name == b"policyIdentifier" {
            policy = Some(object(value).ok_or(ExtError::Check)?);
        } else if name.starts_with(b"CPS") {
            let cps: ObjectIdentifier = "1.3.6.1.5.5.7.2.1".parse().map_err(|_| ExtError::Check)?;
            qualifiers.push(sequence(&[oid_der(&cps), element(Tag::IA5_STRING, value)]));
        } else if name.starts_with(b"userNotice") {
            let notice = value.strip_prefix(b"@").ok_or(ExtError::Check)?;
            let notice = section_values(config, notice)?;
            let id: ObjectIdentifier = "1.3.6.1.5.5.7.2.2".parse().map_err(|_| ExtError::Check)?;
            qualifiers.push(sequence(&[oid_der(&id), user_notice(notice, ia5org)?]));
        } else {
            return Err(ExtError::Check);
        }
    }
    let policy = policy.ok_or(ExtError::Check)?;
    let mut fields = vec![oid_der(&policy)];
    if !qualifiers.is_empty() {
        fields.push(sequence(&qualifiers));
    }
    Ok(sequence(&fields))
}

const VISIBLE_STRING: Tag = Tag::new(oxi_ssl::asn1::Class::Universal, false, 26);
const BMP_STRING: Tag = Tag::new(oxi_ssl::asn1::Class::Universal, false, 30);

/// A DisplayText: VisibleString, or the type a `UTF8:`, `BMP:` or
/// `VISIBLE:` prefix names, its contents the value's octets as they are,
/// even under BMPString, as the oracle writes them.
fn display_text(value: &[u8]) -> Vec<u8> {
    if let Some(text) = value.strip_prefix(b"UTF8:") {
        return element(Tag::UTF8_STRING, text);
    }
    if let Some(text) = value.strip_prefix(b"BMP:") {
        return element(BMP_STRING, text);
    }
    let text = value.strip_prefix(b"VISIBLE:").unwrap_or(value);
    element(VISIBLE_STRING, text)
}

fn user_notice(section: &Section, ia5org: bool) -> Result<Vec<u8>> {
    let mut organization = None;
    let mut numbers = None;
    let mut explicit = None;
    for (name, value) in section.values() {
        match name.as_slice() {
            b"explicitText" => explicit = Some(display_text(value)),
            b"organization" => {
                let tag = if ia5org {
                    Tag::IA5_STRING
                } else {
                    VISIBLE_STRING
                };
                organization = Some(element(tag, value));
            }
            b"noticeNumbers" => {
                let mut list = Vec::new();
                for (number, rest) in parse_list(value)? {
                    if rest.is_some() {
                        return Err(ExtError::Check);
                    }
                    list.push(element(Tag::INTEGER, &integer(&number)?));
                }
                numbers = Some(sequence(&list));
            }
            _ => return Err(ExtError::Check),
        }
    }
    let mut fields = Vec::new();
    match (organization, numbers) {
        (None, None) => {}
        (organization, numbers) => {
            let organization = organization.unwrap_or_else(|| vec![0x3f, 0x80, 0x00, 0x00]);
            let numbers = numbers.unwrap_or_else(|| sequence(&[]));
            fields.push(sequence(&[organization, numbers]));
        }
    }
    fields.extend(explicit);
    Ok(sequence(&fields))
}

fn policy_constraints(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut require = None;
    let mut inhibit = None;
    for (name, value) in values(input)? {
        let slot = match name.as_slice() {
            b"requireExplicitPolicy" => &mut require,
            b"inhibitPolicyMapping" => &mut inhibit,
            _ => return Err(ExtError::Check),
        };
        let number = integer(value.as_deref().ok_or(ExtError::Check)?)?;
        if slot.replace(number).is_some() {
            return Err(ExtError::Check);
        }
    }
    if require.is_none() && inhibit.is_none() {
        return Err(ExtError::Check);
    }
    let mut fields = Vec::new();
    if let Some(number) = require {
        fields.push(element(Tag::context(0), &number));
    }
    if let Some(number) = inhibit {
        fields.push(element(Tag::context(1), &number));
    }
    Ok(Some(sequence(&fields)))
}

fn inhibit_any_policy(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    Ok(Some(element(Tag::INTEGER, &integer(input.value)?)))
}

fn name_constraints(input: &Input<'_>, pass: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut permitted = Vec::new();
    let mut excluded = Vec::new();
    for (name, value) in values(input)? {
        let (list, rest) = if let Some(rest) = name.strip_prefix(b"permitted;") {
            (&mut permitted, rest)
        } else if let Some(rest) = name.strip_prefix(b"excluded;") {
            (&mut excluded, rest)
        } else {
            return Err(ExtError::Check);
        };
        for base in general_names_of(input, rest, value.as_deref(), NameUse::Constraint, pass)? {
            list.push(sequence(&[base]));
        }
    }
    let mut fields = Vec::new();
    if !permitted.is_empty() {
        fields.push(element(Tag::context_constructed(0), &permitted.concat()));
    }
    if !excluded.is_empty() {
        fields.push(element(Tag::context_constructed(1), &excluded.concat()));
    }
    Ok(Some(sequence(&fields)))
}

fn policy_mappings(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut list = Vec::new();
    for (name, value) in values(input)? {
        let issuer = object(&name).ok_or(ExtError::Check)?;
        let subject = object(&value.ok_or(ExtError::Check)?).ok_or(ExtError::Check)?;
        list.push(sequence(&[oid_der(&issuer), oid_der(&subject)]));
    }
    Ok(Some(sequence(&list)))
}

fn ia5(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    Ok(Some(element(Tag::IA5_STRING, input.value)))
}

fn no_check(_: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    Ok(Some(vec![0x05, 0x00]))
}

fn tls_feature(input: &Input<'_>, _: &mut Build<'_>) -> Result<Option<Vec<u8>>> {
    let mut list = Vec::new();
    for (name, value) in values(input)? {
        let text = value.unwrap_or(name);
        let number: u16 = if text.eq_ignore_ascii_case(b"status_request") {
            5
        } else if text.eq_ignore_ascii_case(b"status_request_v2") {
            17
        } else if !text.is_empty() && text.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(&text)
                .ok()
                .and_then(|digits| digits.parse().ok())
                .ok_or(ExtError::Check)?
        } else {
            return Err(ExtError::Check);
        };
        let magnitude = number.to_be_bytes();
        list.push(element(Tag::INTEGER, &twos_complement(&magnitude, false)));
    }
    Ok(Some(sequence(&list)))
}

/// One value of OpenSSL's ASN.1 generator (ASN1_generate_nconf(3)):
/// modifiers, then a type and its value. Each string read and each element
/// made, at every level, is taken from `budget`.
///
/// # Errors
///
/// [`ExtError::Check`] for a string the generator refuses, or when the
/// budget runs out.
fn generate(config: &Config, text: &[u8], budget: &Cell<usize>) -> Result<Vec<u8>> {
    generate_at(config, &object, text, 0, budget)
}

/// How the generator reads the text of an `OID` value: [`object`] for an
/// extension, and for `asn1parse` with `-oid` the names its file adds too.
pub(crate) type Objects<'a> = &'a dyn Fn(&[u8]) -> Option<ObjectIdentifier>;

/// One value of the ASN.1 generator under the work bound of a section's
/// `ASN1:` values, as `asn1parse -genstr` and `-genconf` give it, its
/// objects read by `objects`. `None` for a string the generator refuses.
pub(crate) fn generate_value(
    config: &Config,
    objects: Objects<'_>,
    text: &[u8],
) -> Option<Vec<u8>> {
    generate_at(config, objects, text, 0, &Cell::new(MAX_GENERATED)).ok()
}

/// Nested SEQUENCE and SET sections go at most this deep.
const MAX_GENERATE_DEPTH: usize = 32;

/// The work one section's `ASN1:` values may do: the bytes of the strings
/// they read and of the elements they make, counted at every level. A
/// section whose values name others twice over doubles its output at each
/// level, which the depth bound alone lets reach 2^32 elements; the oracle
/// runs until memory runs out. An extension a mebibyte long is far past any
/// certificate's.
const MAX_GENERATED: usize = 1 << 20;

/// Takes `bytes` from `budget`, or fails when there are not that many.
fn spend(budget: &Cell<usize>, bytes: usize) -> Result<()> {
    budget.set(budget.get().checked_sub(bytes).ok_or(ExtError::Check)?);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Ascii,
    Utf8,
    Hex,
    BitList,
}

enum Wrap {
    Explicit(Tag),
    Octet,
    Sequence,
    Set,
    Bit,
}

fn generate_at(
    config: &Config,
    objects: Objects<'_>,
    text: &[u8],
    depth: usize,
    budget: &Cell<usize>,
) -> Result<Vec<u8>> {
    if depth > MAX_GENERATE_DEPTH {
        return Err(ExtError::Check);
    }
    spend(budget, text.len())?;
    let mut rest = text;
    let mut format = Format::Ascii;
    let mut wraps: Vec<Wrap> = Vec::new();
    let mut implicit_tag = None;
    loop {
        let end = rest
            .iter()
            .position(|&byte| byte == b',')
            .unwrap_or(rest.len());
        let token = trim(&rest[..end]);
        let (word, argument) = match token.iter().position(|&byte| byte == b':') {
            Some(colon) => (&token[..colon], Some(&token[colon + 1..])),
            None => (token, None),
        };
        let upper = word.to_ascii_uppercase();
        let modifier = match upper.as_slice() {
            b"EXP" | b"EXPLICIT" => Some(Wrap::Explicit(tag_number(argument)?)),
            b"IMP" | b"IMPLICIT" => {
                implicit_tag = Some(tag_number(argument)?);
                None
            }
            b"OCTWRAP" => Some(Wrap::Octet),
            b"SEQWRAP" => Some(Wrap::Sequence),
            b"SETWRAP" => Some(Wrap::Set),
            b"BITWRAP" => Some(Wrap::Bit),
            b"FORMAT" => {
                format = match argument.map(<[u8]>::to_ascii_uppercase).as_deref() {
                    Some(b"ASCII") => Format::Ascii,
                    Some(b"UTF8") => Format::Utf8,
                    Some(b"HEX") => Format::Hex,
                    Some(b"BITLIST") => Format::BitList,
                    _ => return Err(ExtError::Check),
                };
                None
            }
            _ => {
                let start = skip_spaces(rest, 0);
                let typed = &rest[start..];
                let (word, value) = match typed.iter().position(|&byte| byte == b':') {
                    Some(colon) => (&typed[..colon], Some(&typed[colon + 1..])),
                    None => (trim(typed), None),
                };
                let mut der = primitive(config, objects, word, value, format, depth, budget)?;
                if let Some(tag) = implicit_tag {
                    der = retag(&der, tag)?;
                }
                spend(budget, der.len())?;
                for wrap in wraps.iter().rev() {
                    der = match wrap {
                        Wrap::Explicit(tag) => {
                            element(Tag::new(tag.class(), true, tag.number()), &der)
                        }
                        Wrap::Octet => element(Tag::OCTET_STRING, &der),
                        Wrap::Sequence => element(Tag::SEQUENCE, &der),
                        Wrap::Set => element(Tag::SET, &der),
                        Wrap::Bit => {
                            let mut contents = vec![0];
                            contents.extend(der);
                            element(Tag::BIT_STRING, &contents)
                        }
                    };
                    spend(budget, der.len())?;
                }
                return Ok(der);
            }
        };
        if let Some(modifier) = modifier {
            wraps.push(modifier);
        }
        if end == rest.len() {
            return Err(ExtError::Check);
        }
        rest = &rest[end + 1..];
    }
}

/// A tag number with an optional class letter: `U`, `A`, `P` or `C`.
fn tag_number(argument: Option<&[u8]>) -> Result<Tag> {
    let argument = argument.ok_or(ExtError::Check)?;
    let digits_end = argument
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(argument.len());
    let number: u32 = std::str::from_utf8(&argument[..digits_end])
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(ExtError::Check)?;
    let class = match &argument[digits_end..] {
        b"" | b"C" => oxi_ssl::asn1::Class::ContextSpecific,
        b"U" => oxi_ssl::asn1::Class::Universal,
        b"A" => oxi_ssl::asn1::Class::Application,
        b"P" => oxi_ssl::asn1::Class::Private,
        _ => return Err(ExtError::Check),
    };
    Ok(Tag::new(class, false, number))
}

/// `der` under an implicit tag, keeping whether it is constructed.
fn retag(der: &[u8], tag: Tag) -> Result<Vec<u8>> {
    let inner = oxi_ssl::asn1::Reader::new(der)
        .read_element()
        .map_err(|_| ExtError::Check)?;
    let constructed = inner.tag().is_constructed();
    Ok(element(
        Tag::new(tag.class(), constructed, tag.number()),
        inner.contents(),
    ))
}

fn primitive(
    config: &Config,
    objects: Objects<'_>,
    word: &[u8],
    value: Option<&[u8]>,
    format: Format,
    depth: usize,
    budget: &Cell<usize>,
) -> Result<Vec<u8>> {
    let upper = word.to_ascii_uppercase();
    let need = || value.ok_or(ExtError::Check);
    let string = |tag: Tag| -> Result<Vec<u8>> {
        let bytes = need()?;
        let chars: Vec<char> = match format {
            Format::Utf8 => std::str::from_utf8(bytes)
                .map_err(|_| ExtError::Check)?
                .chars()
                .collect(),
            Format::Ascii => bytes.iter().map(|&byte| char::from(byte)).collect(),
            _ => return Err(ExtError::Check),
        };
        let contents: Vec<u8> = match tag.number() {
            12 => chars.iter().collect::<String>().into_bytes(),
            30 => chars
                .iter()
                .map(|&c| u16::try_from(u32::from(c)).map_err(|_| ExtError::Check))
                .collect::<Result<Vec<u16>>>()?
                .into_iter()
                .flat_map(u16::to_be_bytes)
                .collect(),
            28 => chars
                .iter()
                .flat_map(|&c| u32::from(c).to_be_bytes())
                .collect(),
            _ => chars
                .iter()
                .map(|&c| u8::try_from(u32::from(c)).map_err(|_| ExtError::Check))
                .collect::<Result<Vec<u8>>>()?,
        };
        Ok(element(tag, &contents))
    };
    let universal = |number: u32| Tag::new(oxi_ssl::asn1::Class::Universal, false, number);
    match upper.as_slice() {
        b"BOOL" | b"BOOLEAN" => {
            let truth = boolean(value)?;
            Ok(vec![0x01, 0x01, if truth { 0xff } else { 0x00 }])
        }
        b"NULL" => match value {
            None | Some(b"") => Ok(vec![0x05, 0x00]),
            Some(_) => Err(ExtError::Check),
        },
        b"INT" | b"INTEGER" => Ok(element(Tag::INTEGER, &integer(need()?)?)),
        b"ENUM" | b"ENUMERATED" => Ok(element(Tag::ENUMERATED, &integer(need()?)?)),
        b"OID" | b"OBJECT" => Ok(oid_der(&objects(need()?).ok_or(ExtError::Check)?)),
        b"UTC" | b"UTCTIME" => {
            let time = need().ok().filter(|time| is_time(time, 2));
            Ok(element(Tag::UTC_TIME, time.ok_or(ExtError::Check)?))
        }
        b"GENTIME" | b"GENERALIZEDTIME" => {
            let time = need().ok().filter(|time| is_time(time, 4));
            Ok(element(Tag::GENERALIZED_TIME, time.ok_or(ExtError::Check)?))
        }
        b"OCT" | b"OCTETSTRING" => {
            let bytes = need()?;
            let contents = match format {
                Format::Hex => hex_string(bytes)?,
                Format::Ascii | Format::Utf8 => bytes.to_vec(),
                Format::BitList => return Err(ExtError::Check),
            };
            Ok(element(Tag::OCTET_STRING, &contents))
        }
        b"BITSTR" | b"BITSTRING" => {
            let bytes = need()?;
            match format {
                Format::Hex => {
                    let mut contents = vec![0];
                    contents.extend(hex_string(bytes)?);
                    Ok(element(Tag::BIT_STRING, &contents))
                }
                Format::BitList => {
                    let mut set = Vec::new();
                    let mut highest = None;
                    for item in bytes.split(|&byte| byte == b',') {
                        let bit: usize = std::str::from_utf8(trim(item))
                            .ok()
                            .and_then(|digits| digits.parse().ok())
                            .ok_or(ExtError::Check)?;
                        // The bit number sets the length, so it is held to
                        // the budget before anything is allocated for it.
                        if bit / 8 >= budget.get() {
                            return Err(ExtError::Check);
                        }
                        if set.len() <= bit / 8 {
                            set.resize(bit / 8 + 1, 0);
                        }
                        set[bit / 8] |= 0x80 >> (bit % 8);
                        highest = highest.max(Some(bit));
                    }
                    Ok(named_bits(&set, highest))
                }
                Format::Ascii | Format::Utf8 => {
                    let mut contents = vec![0];
                    contents.extend_from_slice(bytes);
                    Ok(element(Tag::BIT_STRING, &contents))
                }
            }
        }
        b"UNIV" | b"UNIVERSALSTRING" => string(universal(28)),
        b"IA5" | b"IA5STRING" => string(Tag::IA5_STRING),
        b"UTF8" | b"UTF8STRING" => string(Tag::UTF8_STRING),
        b"BMP" | b"BMPSTRING" => string(universal(30)),
        b"VISIBLE" | b"VISIBLESTRING" => string(universal(26)),
        b"PRINTABLE" | b"PRINTABLESTRING" => string(Tag::PRINTABLE_STRING),
        b"T61" | b"T61STRING" | b"TELETEXSTRING" => string(universal(20)),
        b"GENSTR" | b"GENERALSTRING" => string(universal(27)),
        b"NUMERIC" | b"NUMERICSTRING" => string(universal(18)),
        b"SEQ" | b"SEQUENCE" | b"SET" => {
            let mut items = Vec::new();
            if let Some(name) = value {
                let section = section_values(config, name)?;
                for (_, line) in section.values() {
                    items.push(generate_at(config, objects, line, depth + 1, budget)?);
                }
            }
            if upper == b"SET" {
                items.sort();
                Ok(element(Tag::SET, &items.concat()))
            } else {
                Ok(sequence(&items))
            }
        }
        _ => Err(ExtError::Check),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Build, ExtError, MAX_GENERATED, build, integer, ip_address, is_time, named_bits, object,
        parse_list,
    };
    use crate::config::Config;

    struct NoEnvironment;

    impl crate::config::Environment for NoEnvironment {
        fn var(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    /// A section whose `ASN1:` value nests `levels` sections, each naming
    /// the next twice, over the leaf `leaf`: 2^levels leaves.
    fn fan_out(levels: usize, leaf: &str) -> Config {
        let mut text = String::from("[e]\n1.2.3.4 = ASN1:SEQUENCE:s0\n");
        for level in 0..levels {
            let next = level + 1;
            text.push_str(&format!(
                "[s{level}]\na = SEQUENCE:s{next}\nb = SEQUENCE:s{next}\n"
            ));
        }
        text.push_str(&format!("[s{levels}]\nx = {leaf}\n"));
        Config::parse_with(text.as_bytes(), &NoEnvironment).unwrap_or_default()
    }

    #[test]
    fn generated_values_stop_at_the_work_bound() {
        let built = |config: &Config| build(config, b"e", Build::Check, Vec::new());
        let octets = |len: usize| format!("FORMAT:HEX,OCTETSTRING:{}", "ab".repeat(len));
        // 32 leaves of 1,000 octets fit; 2,048 of them, two mebibytes, do not.
        let small = built(&fan_out(5, &octets(1000)));
        assert_eq!(small.as_ref().map(Vec::len), Ok(1));
        const { assert!(MAX_GENERATED < 2048 * 1000) };
        assert_eq!(
            built(&fan_out(11, &octets(1000))).err(),
            Some(ExtError::Check)
        );
        // A leaf of 32 bytes of text that makes a kilobyte: the output,
        // not the text read, runs out the bound.
        let bits = "FORMAT:BITLIST,BITSTRING:8000";
        assert_eq!(built(&fan_out(4, bits)).as_ref().map(Vec::len), Ok(1));
        assert_eq!(built(&fan_out(11, bits)).err(), Some(ExtError::Check));
        // Thirty levels would be 2^30 leaves; the bound ends it at once.
        assert_eq!(built(&fan_out(30, "NULL")).err(), Some(ExtError::Check));
        // One bit number past the bound fails before its bytes are made:
        // the fuzzer's 37 bytes asked for a gigabyte.
        let far = "FORMAT:BITLIST,BITSTRING:924967297";
        assert_eq!(built(&fan_out(0, far)).err(), Some(ExtError::Check));
        let edge = format!("FORMAT:BITLIST,BITSTRING:{}", 8 * (MAX_GENERATED / 4));
        assert_eq!(built(&fan_out(0, &edge)).as_ref().map(Vec::len), Ok(1));
    }

    #[test]
    fn integers_read_as_the_oracle_reads_them() {
        assert_eq!(integer(b"0x10"), Ok(vec![0x10]));
        assert_eq!(integer(b"010"), Ok(vec![10]));
        assert_eq!(integer(b"-1"), Ok(vec![0xff]));
        assert_eq!(integer(b"-0x10"), Ok(vec![0xf0]));
        assert_eq!(integer(b"128"), Ok(vec![0x00, 0x80]));
        assert!(integer(b"+5").is_err());
        assert!(integer(b"").is_err());
    }

    #[test]
    fn addresses_parse_strictly() {
        assert_eq!(ip_address(b"192.0.2.1"), Some(vec![192, 0, 2, 1]));
        assert_eq!(ip_address(b"01.2.3.4"), None);
        assert_eq!(ip_address(b"::").map(|a| a.len()), Some(16));
        assert_eq!(ip_address(b"1:2:3:4:5:6:7::").map(|a| a[13]), Some(7));
        assert_eq!(ip_address(b"1::2::3"), None);
        assert_eq!(ip_address(b"12345::"), None);
        assert_eq!(ip_address(b"1:2:3:4:5:6:1.2.3.4").map(|a| a[15]), Some(4));
    }

    #[test]
    fn lists_end_at_a_cr_and_strip_back_to_the_second_byte() {
        let items = |text: &[u8]| {
            parse_list(text).map(|items| {
                items
                    .into_iter()
                    .map(|(name, value)| (String::from_utf8(name), value.map(String::from_utf8)))
                    .map(|(name, value)| (name.unwrap_or_default(), value.and_then(Result::ok)))
                    .collect::<Vec<_>>()
            })
        };
        let pair = |name: &str, value: Option<&str>| (name.to_string(), value.map(str::to_string));
        assert_eq!(
            items(b" DNS : ab \t, DNS:a \t"),
            Ok(vec![pair("DNS", Some("ab")), pair("DNS", Some("a \t"))])
        );
        assert_eq!(
            items(b"digitalSignature\r,keyCertSign"),
            Ok(vec![pair("digitalSignature\r,keyCertSign", None)])
        );
        assert_eq!(
            items(b"DNS:a,\rDNS:b"),
            Ok(vec![pair("DNS", Some("a")), pair("DNS:b", None)])
        );
        assert_eq!(
            items(b"DNS:a\r,DNS:b \n"),
            Ok(vec![pair("DNS", Some("a\r,DNS:b"))])
        );
        assert_eq!(
            items(b"DNS:\ra,DNS:b"),
            Ok(vec![pair("DNS", Some("a,DNS:b"))])
        );
        assert_eq!(
            items(b"DNS:a,DNS:b\r "),
            Ok(vec![pair("DNS", Some("a")), pair("DNS", Some("b\r "))])
        );
        for refused in [&b"DNS:a,\r "[..], b"DNS:a,", b"DNS: ,b", b" :a", b""] {
            assert_eq!(items(refused), Err(ExtError::Check), "{refused:?}");
        }
    }

    /// What OpenSSL 4.1.1 and 3.5.10 take and refuse, each found by
    /// `asn1parse -genstr`.
    #[test]
    fn times_check_as_the_oracle_checks_them() {
        for utc in [
            "260101000000Z",
            "2601010000+0100",
            "260101000000-1259",
            "240229000000Z",
            "000229000000Z",
            "480229000000Z",
            "520229000000Z",
            "261231235959Z",
            "260101000000-0000",
        ] {
            assert!(is_time(utc.as_bytes(), 2), "{utc}");
        }
        for utc in [
            "20260101",
            "2601010000Z",
            "260101000000",
            "260229000000Z",
            "500229000000Z",
            "261301000000Z",
            "260100000000Z",
            "260431000000Z",
            "260101240000Z",
            "260101006000Z",
            "260101000060Z",
            "260101000000+1300",
            "260101000000+0060",
            "260101000000+01",
            "260101000000z",
            "260101000000.5Z",
            " 260101000000Z",
            "260101000000Z ",
            "260101000000ZZ",
        ] {
            assert!(!is_time(utc.as_bytes(), 2), "{utc}");
        }
        for generalized in [
            "20260101000000Z",
            "202601010000+0100",
            "20260101000000.5Z",
            "20260101000000.123456789012345678901234567890Z",
            "20260101000000.5-1259",
            "20000229000000Z",
            "16000229000000Z",
            "00000101000000Z",
        ] {
            assert!(is_time(generalized.as_bytes(), 4), "{generalized}");
        }
        for generalized in [
            "202601010000Z",
            "20260101000000",
            "20260101000000.Z",
            "202601010000.5Z",
            "20260101000000.5",
            "19000229000000Z",
            "21000229000000Z",
            "20260101000000+1300",
            "20260101000000,5Z",
        ] {
            assert!(!is_time(generalized.as_bytes(), 4), "{generalized}");
        }
    }

    /// What OpenSSL 4.1.1 and 3.5.10 make of an object's text, each found
    /// by `asn1parse -genstr OID:...`.
    #[test]
    fn objects_read_as_the_oracle_reads_them() {
        let dotted = |text: &str| object(text.as_bytes()).map(|oid| oid.to_string());
        for (text, oid) in [
            ("1.2.03.4", "1.2.3.4"),
            ("1.2.3.4.", "1.2.3.4"),
            ("1.2.3.4..", "1.2.3.4.0"),
            ("1.2..3", "1.2.0.3"),
            ("1 2 3", "1.2.3"),
            ("1.2.3 ", "1.2.3"),
            ("1.2.3  ", "1.2.3.0"),
            ("1 .", "1.0"),
            ("1.039", "1.39"),
            ("2.999", "2.999"),
            ("CN", "2.5.4.3"),
        ] {
            assert_eq!(dotted(text).as_deref(), Some(oid), "{text}");
        }
        for text in [
            "1", "1.", "2 ", "01.2.3", ".1.2.3", " 1.2.3", "3.1", "0.40", "0.040", "1.2.3a",
            "1\t2.3", "1.+2", "CN ", "cn",
        ] {
            assert_eq!(dotted(text), None, "{text}");
        }
    }

    #[test]
    fn named_bits_drop_trailing_zeros() {
        assert_eq!(
            named_bits(&[0x80, 0], Some(0)),
            vec![0x03, 0x02, 0x07, 0x80]
        );
        assert_eq!(
            named_bits(&[0x00, 0x80], Some(8)),
            vec![0x03, 0x03, 0x07, 0x00, 0x80]
        );
    }
}
