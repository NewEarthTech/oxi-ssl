//! A certificate in text form, as `openssl x509 -text` 4.1.1 prints it,
//! and its extensions as `-ext` prints them; a CRL as `openssl crl -text`
//! prints it.
//!
//! Each known extension decodes with its own reader here and prints in one
//! of the oracle's three shapes (`Shape`): one line, a list of lines, or
//! lines the printer lays out itself. An extension that is not known, or
//! that does not decode, prints its extnValue octets as text, each octet
//! outside space to tilde but a newline or carriage return as a dot
//! (docs/research/cli-x509.md, "The text form"). Under `-certopt
//! ext_parse` it prints the lines `asn1parse -i -dump` prints instead.

use oxi_ssl::asn1::{Class, DateTime, Element, ObjectIdentifier, Reader, Tag};
use oxi_ssl::pkcs::PublicKey;
use oxi_ssl::x509::name::{NameContext, NameFlags, object_name};
use oxi_ssl::x509::{
    AttributeValue, Certificate, CertificateRequest, CertificateRevocationList, CrlVersion,
    Extension, Name, RequestAttribute, SignatureAlgorithm, Time, Version,
};

use crate::commands::hex_pair;

/// What `-certopt` leaves out of `-text`, and how it prints an extension
/// it does not know.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CertOpt {
    /// `no_header`: the `Certificate:` and `Data:` lines.
    pub no_header: bool,
    /// `no_version`.
    pub no_version: bool,
    /// `no_serial`.
    pub no_serial: bool,
    /// `no_signame`: the signature algorithm inside the TBSCertificate.
    pub no_signame: bool,
    /// `no_validity`.
    pub no_validity: bool,
    /// `no_subject`.
    pub no_subject: bool,
    /// `no_issuer`.
    pub no_issuer: bool,
    /// `no_pubkey`.
    pub no_pubkey: bool,
    /// `no_sigdump`: the signature algorithm and value after the TBS.
    pub no_sigdump: bool,
    /// `no_aux`: the trust settings.
    pub no_aux: bool,
    /// `no_extensions`.
    pub no_extensions: bool,
    /// `no_attributes`: a request's attributes but the extensions it asks
    /// for.
    pub no_attributes: bool,
    /// How an extension that does not print is shown.
    pub unknown: Unknown,
}

/// How an extension the oracle has no printer for, or whose value does not
/// decode, is shown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Unknown {
    /// `ext_default`: its octets as text.
    #[default]
    Text,
    /// `ext_error`: `<Not Supported>`.
    Error,
    /// `ext_dump`: a hex dump.
    Dump,
    /// `ext_parse`: an ASN.1 parse, or the text form when it does not
    /// parse.
    Parse,
}

impl CertOpt {
    /// Applies one `-certopt` or `-reqopt` value: a comma-separated list
    /// of words, case ignored, each maybe followed by `:` and a value the
    /// option ignores. A list with an empty item or an empty value after
    /// `:` changes nothing and is no error, as the oracle reads it.
    ///
    /// # Errors
    ///
    /// The first word that is not an option.
    pub fn apply<'v>(&mut self, value: &'v str) -> Result<(), &'v str> {
        let Some(words) = option_list(value) else {
            return Ok(());
        };
        let mut set = *self;
        for word in words {
            match word.to_ascii_lowercase().as_str() {
                "compatible" | "ext_default" => set.unknown = Unknown::Text,
                "no_header" => set.no_header = true,
                "no_version" => set.no_version = true,
                "no_serial" => set.no_serial = true,
                "no_signame" => set.no_signame = true,
                "no_validity" => set.no_validity = true,
                "no_subject" => set.no_subject = true,
                "no_issuer" => set.no_issuer = true,
                "no_pubkey" => set.no_pubkey = true,
                "no_sigdump" => set.no_sigdump = true,
                "no_aux" => set.no_aux = true,
                "no_extensions" => set.no_extensions = true,
                "no_attributes" => set.no_attributes = true,
                "ext_error" => set.unknown = Unknown::Error,
                "ext_dump" => set.unknown = Unknown::Dump,
                "ext_parse" => set.unknown = Unknown::Parse,
                "ca_default" => {
                    set.no_issuer = true;
                    set.no_pubkey = true;
                    set.no_header = true;
                    set.no_version = true;
                }
                _ => return Err(word),
            }
        }
        *self = set;
        Ok(())
    }
}

/// The words of a `name[:value],...` list, white space around each name
/// and value trimmed, or `None` when an item has no name or a `:` no
/// value.
fn option_list(value: &str) -> Option<Vec<&str>> {
    if value.trim().is_empty() {
        return None;
    }
    value
        .split(',')
        .map(|item| {
            let (name, rest) = match item.split_once(':') {
                Some((name, rest)) => (name.trim(), Some(rest.trim())),
                None => (item.trim(), None),
            };
            (!name.is_empty() && rest != Some("")).then_some(name)
        })
        .collect()
}

/// How dates print: `-dateopt rfc_822` (the default) or `iso_8601`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DateFormat {
    /// `Jan  1 00:00:00 2026 GMT`.
    #[default]
    Rfc822,
    /// `2026-01-01 00:00:00Z`.
    Iso8601,
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A date as `-dates` and `-text` print it.
pub fn date(time: &DateTime, format: DateFormat) -> String {
    match format {
        DateFormat::Rfc822 => format!(
            "{} {:2} {:02}:{:02}:{:02} {} GMT",
            MONTHS[usize::from(time.month().clamp(1, 12)) - 1],
            time.day(),
            time.hour(),
            time.minute(),
            time.second(),
            time.year()
        ),
        DateFormat::Iso8601 => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
            time.year(),
            time.month(),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        ),
    }
}

/// Everything `-text` takes besides the certificate.
pub struct TextOptions<'a> {
    /// `-nameopt`.
    pub names: NameFlags,
    /// `-dateopt`.
    pub dates: DateFormat,
    /// `-certopt`.
    pub certopt: CertOpt,
    /// The trust settings the certificate was read with, as the DER after
    /// it in a TRUSTED CERTIFICATE.
    pub aux: Option<&'a [u8]>,
    /// Whether the public key loads to be printed: under the base provider
    /// alone none does, and its block says so.
    pub keys: bool,
}

fn push_str(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(text.as_bytes());
}

fn indent(out: &mut Vec<u8>, width: usize) {
    out.resize(out.len() + width, b' ');
}

/// Octets as lowercase hex pairs joined by `:`.
fn colon_hex(bytes: &[u8], upper: bool) -> String {
    let mut text = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            text.push(':');
        }
        for digit in hex_pair(*byte) {
            let digit = char::from(digit);
            text.push(if upper {
                digit.to_ascii_uppercase()
            } else {
                digit
            });
        }
    }
    text
}

/// A hex dump of `bytes`, `per_line` octets to a line indented by
/// `width`, every line but the last ending in `:`.
pub(crate) fn dump(out: &mut Vec<u8>, bytes: &[u8], width: usize, per_line: usize) {
    let lines = bytes.chunks(per_line).count();
    for (index, line) in bytes.chunks(per_line).enumerate() {
        indent(out, width);
        push_str(out, &colon_hex(line, false));
        if index + 1 < lines {
            out.push(b':');
        }
        out.push(b'\n');
    }
}

/// An object identifier by its long name when OpenSSL has one, else dotted.
pub fn long_name(oid: &ObjectIdentifier) -> String {
    object_name(oid).map_or_else(|| oid.to_string(), |(_, long)| long.to_string())
}

/// A two's complement INTEGER in decimal, any size.
pub fn integer_decimal(bytes: &[u8]) -> String {
    let negative = bytes.first().is_some_and(|first| first & 0x80 != 0);
    let mut magnitude: Vec<u8> = if negative {
        let mut inverted: Vec<u8> = bytes.iter().map(|byte| !byte).collect();
        for byte in inverted.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        inverted
    } else {
        bytes.to_vec()
    };
    let mut digits = Vec::new();
    while magnitude.iter().any(|&byte| byte != 0) {
        let mut remainder = 0u32;
        for byte in &mut magnitude {
            let value = (remainder << 8) | u32::from(*byte);
            *byte = (value / 10) as u8;
            remainder = value % 10;
        }
        digits.push(b'0' + remainder as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    if negative {
        digits.push(b'-');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

/// The `Serial Number:` lines: the number and its hex when it fits in 64
/// signed bits, otherwise its magnitude's octets on the next line.
fn serial(out: &mut Vec<u8>, bytes: &[u8]) {
    let negative = bytes.first().is_some_and(|first| first & 0x80 != 0);
    let value = (bytes.len() <= 8).then(|| {
        let fill = if negative { 0xff } else { 0 };
        let mut wide = [fill; 8];
        wide[8 - bytes.len()..].copy_from_slice(bytes);
        i64::from_be_bytes(wide)
    });
    match value {
        Some(value) if value < 0 => push_str(
            out,
            &format!(
                "        Serial Number: {value} (-{:#x})\n",
                value.unsigned_abs()
            ),
        ),
        Some(value) => push_str(
            out,
            &format!("        Serial Number: {value} ({value:#x})\n"),
        ),
        None => {
            push_str(out, "        Serial Number:\n");
            let magnitude = magnitude(bytes);
            if negative {
                push_str(out, "             (Negative)");
            } else {
                indent(out, 12);
            }
            push_str(out, &colon_hex(&magnitude, false));
            out.push(b'\n');
        }
    }
}

/// The magnitude of a two's complement INTEGER, without leading zeros.
fn magnitude(bytes: &[u8]) -> Vec<u8> {
    let negative = bytes.first().is_some_and(|first| first & 0x80 != 0);
    let mut value: Vec<u8> = bytes.to_vec();
    if negative {
        for byte in &mut value {
            *byte = !*byte;
        }
        for byte in value.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
    }
    let start = value
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(value.len());
    value.split_off(start)
}

/// The name of a signature algorithm as `-text` prints it.
pub(crate) fn signature_name(algorithm: &SignatureAlgorithm) -> String {
    match algorithm {
        SignatureAlgorithm::RsaPss(_) => "rsassaPss".to_string(),
        _ => match algorithm.algorithm() {
            Some(known) => known.name().to_string(),
            None => long_name(algorithm.oid()),
        },
    }
}

/// The RSASSA-PSS parameter lines a signature algorithm prints after its
/// name, at `width`.
pub(crate) fn pss_lines(out: &mut Vec<u8>, algorithm: &SignatureAlgorithm, width: usize) {
    let SignatureAlgorithm::RsaPss(parameters) = algorithm else {
        return;
    };
    use oxi_ssl::hash::Algorithm as Digest;
    let digest_name = |digest: Digest| match digest {
        Digest::Sha1 => "sha1",
        Digest::Sha224 => "sha224",
        Digest::Sha256 => "sha256",
        Digest::Sha384 => "sha384",
        Digest::Sha512 => "sha512",
        Digest::Sha512_224 => "sha512-224",
        Digest::Sha512_256 => "sha512-256",
        Digest::Sha3_224 => "sha3-224",
        Digest::Sha3_256 => "sha3-256",
        Digest::Sha3_384 => "sha3-384",
        Digest::Sha3_512 => "sha3-512",
        _ => "UNDEF",
    };
    let sha1 = Digest::Sha1;
    let default = |is_default: bool| if is_default { " (default)" } else { "" };
    indent(out, width);
    push_str(
        out,
        &format!(
            "Hash Algorithm: {}{}\n",
            digest_name(parameters.digest),
            default(parameters.digest == sha1)
        ),
    );
    indent(out, width);
    push_str(
        out,
        &format!(
            "Mask Algorithm: mgf1 with {}{}\n",
            digest_name(parameters.mgf1_digest),
            default(parameters.mgf1_digest == sha1)
        ),
    );
    indent(out, width);
    push_str(
        out,
        &format!(
            " Salt Length: 0x{:02X}{}\n",
            parameters.salt_length,
            default(parameters.salt_length == 20)
        ),
    );
    indent(out, width);
    push_str(out, "Trailer Field: 0x01 (default)\n");
}

/// The certificate's `-text` form.
pub fn certificate(certificate: &Certificate, options: &TextOptions<'_>) -> Vec<u8> {
    let opt = options.certopt;
    let mut out = Vec::new();
    if !opt.no_header {
        push_str(&mut out, "Certificate:\n    Data:\n");
    }
    if !opt.no_version {
        let (number, raw) = match certificate.version() {
            Version::V1 => (1, 0),
            Version::V2 => (2, 1),
            _ => (3, 2),
        };
        push_str(
            &mut out,
            &format!("        Version: {number} (0x{raw:x})\n"),
        );
    }
    if !opt.no_serial {
        serial(&mut out, certificate.serial_number().as_bytes());
    }
    if !opt.no_signame {
        let algorithm = certificate.tbs_signature();
        push_str(
            &mut out,
            &format!("        Signature Algorithm: {}", signature_name(algorithm)),
        );
        if matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
            push_str(&mut out, "        ");
        }
        out.push(b'\n');
        pss_lines(&mut out, algorithm, 8);
    }
    if !opt.no_issuer {
        push_str(&mut out, "        Issuer:");
        if !options.names.is_multiline() {
            out.push(b' ');
        }
        out.extend(name_line(certificate.issuer(), options.names));
        out.push(b'\n');
    }
    if !opt.no_validity {
        let validity = certificate.validity();
        push_str(&mut out, "        Validity\n");
        push_str(
            &mut out,
            &format!(
                "            Not Before: {}\n            Not After : {}\n",
                date(&validity.not_before.date_time(), options.dates),
                date(&validity.not_after.date_time(), options.dates)
            ),
        );
    }
    if !opt.no_subject {
        push_str(&mut out, "        Subject:");
        if !options.names.is_multiline() {
            out.push(b' ');
        }
        out.extend(name_line(certificate.subject(), options.names));
        out.push(b'\n');
    }
    if !opt.no_pubkey {
        public_key(
            &mut out,
            certificate.subject_public_key_info(),
            options.keys,
        );
    }
    if !opt.no_extensions && !certificate.extensions().is_empty() {
        push_str(&mut out, "        X509v3 extensions:\n");
        for extension in certificate.extensions() {
            self::extension(&mut out, extension, 12, opt.unknown);
        }
    }
    if !opt.no_sigdump {
        let algorithm = certificate.signature_algorithm();
        push_str(
            &mut out,
            &format!(
                "    Signature Algorithm: {}\n    Signature Value:",
                signature_name(algorithm)
            ),
        );
        if matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
            push_str(&mut out, "        ");
        }
        out.push(b'\n');
        pss_lines(&mut out, algorithm, 8);
        dump(&mut out, certificate.signature_value(), 8, 24);
    }
    if !opt.no_aux
        && let Some(aux) = options.aux
    {
        trust_text(&mut out, aux);
    }
    out
}

/// A CRL's `-text` form, as `openssl crl -text` prints it: the fields of
/// the TBSCertList, its extensions, each entry with its own, then the
/// signature.
pub fn crl(crl: &CertificateRevocationList, options: &TextOptions<'_>) -> Vec<u8> {
    let unknown = options.certopt.unknown;
    let mut out = Vec::new();
    let (number, raw) = match crl.version() {
        CrlVersion::V1 => (1, 0),
        _ => (2, 1),
    };
    push_str(
        &mut out,
        &format!("Certificate Revocation List (CRL):\n    Version {number} (0x{raw:x})\n"),
    );
    let algorithm = crl.tbs_signature();
    push_str(
        &mut out,
        &format!("    Signature Algorithm: {}", signature_name(algorithm)),
    );
    if matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
        push_str(&mut out, "        ");
    }
    out.push(b'\n');
    pss_lines(&mut out, algorithm, 8);
    push_str(&mut out, "    Issuer:");
    if !options.names.is_multiline() {
        out.push(b' ');
    }
    let mut issuer = crl.issuer().print(options.names, NameContext::Indented(8));
    if options.names.is_multiline() {
        issuer.insert(0, b'\n');
    }
    out.extend(issuer);
    out.push(b'\n');
    push_str(
        &mut out,
        &format!(
            "    Last Update: {}\n    Next Update: {}\n",
            time_text(crl.this_update(), options.dates),
            crl.next_update()
                .map_or_else(|| "NONE".to_string(), |time| time_text(time, options.dates))
        ),
    );
    if !crl.extensions().is_empty() {
        push_str(&mut out, "    CRL extensions:\n");
        for extension in crl.extensions() {
            self::extension(&mut out, extension, 8, unknown);
        }
    }
    if crl.revoked_count() == 0 {
        push_str(&mut out, "No Revoked Certificates.\n");
    } else {
        push_str(&mut out, "Revoked Certificates:\n");
    }
    for entry in crl.revoked() {
        push_str(&mut out, "    Serial Number: ");
        out.extend(integer_hex(entry.serial_number().as_bytes()));
        push_str(
            &mut out,
            &format!(
                "\n        Revocation Date: {}\n",
                time_text(entry.revocation_date(), options.dates)
            ),
        );
        if !entry.extensions().is_empty() {
            push_str(&mut out, "        CRL entry extensions:\n");
            for extension in entry.extensions() {
                self::extension(&mut out, extension, 12, unknown);
            }
        }
    }
    let algorithm = crl.signature_algorithm();
    push_str(
        &mut out,
        &format!(
            "    Signature Algorithm: {}\n    Signature Value:",
            signature_name(algorithm)
        ),
    );
    if matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
        push_str(&mut out, "        ");
    }
    out.push(b'\n');
    pss_lines(&mut out, algorithm, 8);
    dump(&mut out, crl.signature_value(), 8, 24);
    out
}

/// An INTEGER as `-serial` and a CRL's entries print it: upper-case hex
/// of its octets, `00` for zero, a `-` before a negative one's magnitude.
pub fn integer_hex(bytes: &[u8]) -> Vec<u8> {
    let negative = bytes.first().is_some_and(|first| first & 0x80 != 0);
    let magnitude = magnitude(bytes);
    let mut text: Vec<u8> = if negative { b"-".to_vec() } else { Vec::new() };
    if magnitude.is_empty() {
        text.extend_from_slice(b"00");
    }
    text.extend(
        colon_hex(&magnitude, true)
            .bytes()
            .filter(|&byte| byte != b':'),
    );
    text
}

/// A CRL number as `crl -crlnumber` and `-text` print it: in decimal up to
/// 128 bits, past that `0x` and its octets in upper-case hex.
pub fn crl_number(bytes: &[u8]) -> String {
    let magnitude = magnitude(bytes);
    let bits = magnitude.first().map_or(0, |first| {
        (magnitude.len() - 1) * 8 + (8 - first.leading_zeros() as usize)
    });
    if bits <= 128 {
        return integer_decimal(bytes);
    }
    let sign = if bytes.first().is_some_and(|first| first & 0x80 != 0) {
        "-"
    } else {
        ""
    };
    format!("{sign}0x{}", colon_hex(&magnitude, true).replace(':', ""))
}

/// The request's `-text` form, as `openssl req -text` prints it: the
/// subject and key as a certificate's, then the attributes, each value of
/// a string type the oracle prints as its octets, and the extensions it
/// asks for.
pub fn request(request: &CertificateRequest, options: &TextOptions<'_>) -> Vec<u8> {
    request_listing(request, request.attributes(), options)
}

/// [`request`] for a request just made, whose attributes print in the
/// order they were made in, as the oracle prints them before it writes the
/// request, which sorts them.
pub fn request_listing(
    request: &CertificateRequest,
    attributes: &[RequestAttribute],
    options: &TextOptions<'_>,
) -> Vec<u8> {
    let opt = options.certopt;
    let mut out = Vec::new();
    if !opt.no_header {
        push_str(&mut out, "Certificate Request:\n    Data:\n");
    }
    if !opt.no_version {
        push_str(&mut out, "        Version: 1 (0x0)\n");
    }
    if !opt.no_subject {
        push_str(&mut out, "        Subject:");
        if !options.names.is_multiline() {
            out.push(b' ');
        }
        out.extend(name_line(request.subject(), options.names));
        out.push(b'\n');
    }
    if !opt.no_pubkey {
        public_key(&mut out, request.subject_public_key_info(), options.keys);
    }
    if !opt.no_attributes {
        attribute_lines(&mut out, request, attributes);
    }
    if !opt.no_extensions {
        push_str(&mut out, "            Requested Extensions:\n");
        for extension in request.requested_extensions().into_iter().flatten() {
            self::extension(&mut out, extension, 16, opt.unknown);
        }
    }
    if !opt.no_sigdump {
        let algorithm = request.signature_algorithm();
        push_str(
            &mut out,
            &format!(
                "    Signature Algorithm: {}\n    Signature Value:",
                signature_name(algorithm)
            ),
        );
        if matches!(algorithm, SignatureAlgorithm::RsaPss(_)) {
            push_str(&mut out, "        ");
        }
        out.push(b'\n');
        pss_lines(&mut out, algorithm, 8);
        dump(&mut out, request.signature_value(), 8, 24);
    }
    out
}

/// The `Attributes:` block: `(none)` for an attributes field that is there
/// and empty, nothing for one left out, and each attribute but the
/// extension request by its long name, a value to a line.
fn attribute_lines(
    out: &mut Vec<u8>,
    request: &CertificateRequest,
    attributes: &[RequestAttribute],
) {
    push_str(out, "        Attributes:\n");
    if attributes.is_empty() {
        if has_attributes_field(request.info_der()) {
            push_str(out, "            (none)\n");
        }
        return;
    }
    for attribute in attributes {
        let values: Vec<Option<Vec<u8>>> = match attribute {
            RequestAttribute::ExtensionRequest(_) => continue,
            RequestAttribute::ChallengePassword(value) => vec![value_octets(value)],
            RequestAttribute::UnstructuredName(values) => values.iter().map(value_octets).collect(),
            RequestAttribute::Other { values, .. } => values
                .iter()
                .map(|value| string_octets(value.tag(), value.contents()))
                .collect(),
        };
        push_str(
            out,
            &format!("            {:<25}", long_name(attribute.oid())),
        );
        for (index, value) in values.iter().enumerate() {
            if index > 0 {
                indent(out, 25);
            }
            out.push(b':');
            match value {
                Some(octets) => out.extend_from_slice(octets),
                None => push_str(out, "unable to print attribute"),
            }
            out.push(b'\n');
        }
    }
}

/// Whether a CertificationRequestInfo carries its `[0]` attributes field.
fn has_attributes_field(info: &[u8]) -> bool {
    let Ok(mut fields) = Reader::new(info).read_sequence() else {
        return false;
    };
    (0..3).all(|_| fields.read_element().is_ok()) && !fields.is_empty()
}

/// The octets the oracle prints for an attribute value: those of a
/// PrintableString, NumericString, TeletexString, IA5String or
/// UTF8String; no other type prints.
fn value_octets(value: &AttributeValue) -> Option<Vec<u8>> {
    match value {
        AttributeValue::Utf8(text)
        | AttributeValue::Printable(text)
        | AttributeValue::Ia5(text)
        | AttributeValue::Numeric(text) => Some(text.as_bytes().to_vec()),
        AttributeValue::Teletex(octets) => Some(octets.clone()),
        AttributeValue::Other(any) => string_octets(any.tag(), any.contents()),
        _ => None,
    }
}

fn string_octets(tag: Tag, contents: &[u8]) -> Option<Vec<u8>> {
    [
        Tag::UTF8_STRING,
        Tag::new(Class::Universal, false, 18),
        Tag::PRINTABLE_STRING,
        Tag::new(Class::Universal, false, 20),
        Tag::IA5_STRING,
    ]
    .contains(&tag)
    .then(|| contents.to_vec())
}

/// A name after `Issuer: ` or `Subject: `.
fn name_line(name: &Name, flags: NameFlags) -> Vec<u8> {
    let mut text = name.print(flags, NameContext::Indented(12));
    if flags.is_multiline() {
        text.insert(0, b'\n');
    }
    text
}

/// The `Subject Public Key Info:` block. A key that does not `load`
/// prints as one that does not decode.
fn public_key(out: &mut Vec<u8>, spki: &[u8], load: bool) {
    push_str(out, "        Subject Public Key Info:\n");
    let algorithm = Reader::new(spki)
        .read_sequence()
        .and_then(|mut fields| fields.read_sequence())
        .and_then(|mut identifier| identifier.read::<ObjectIdentifier>());
    let name = algorithm.map_or_else(|_| "UNDEF".to_string(), |oid| long_name(&oid));
    push_str(out, &format!("            Public Key Algorithm: {name}\n"));
    let text = PublicKey::from_der(spki)
        .ok()
        .and_then(|key| crate::keys::text::public_text(&key));
    let text = text.or_else(|| ec_text(spki)).filter(|_| load);
    match text {
        Some(text) => {
            for line in text.lines() {
                indent(out, 16);
                push_str(out, line);
                out.push(b'\n');
            }
        }
        None => push_str(out, "            Unable to load Public Key\n"),
    }
}

/// Named curves oxi-ssl does not compute on but prints keys of: the curve,
/// its field size in bits, and its NIST name.
/// P-256, P-384 and P-521 are not here: the key decoder takes them, so a
/// key on one that does not decode is one OpenSSL cannot load either, such
/// as a point off the curve.
const CURVES: [(&str, usize, Option<&str>); 18] = [
    ("1.2.840.10045.3.1.1", 192, Some("P-192")),
    ("1.3.132.0.33", 224, Some("P-224")),
    ("1.3.132.0.6", 112, None),
    ("1.3.132.0.7", 112, None),
    ("1.3.132.0.28", 128, None),
    ("1.3.132.0.29", 128, None),
    ("1.3.132.0.9", 160, None),
    ("1.3.132.0.8", 160, None),
    ("1.3.132.0.30", 160, None),
    ("1.3.132.0.31", 192, None),
    ("1.3.132.0.32", 225, None),
    ("1.3.132.0.10", 256, None),
    ("1.3.36.3.3.2.8.1.1.1", 160, None),
    ("1.3.36.3.3.2.8.1.1.3", 192, None),
    ("1.3.36.3.3.2.8.1.1.5", 224, None),
    ("1.3.36.3.3.2.8.1.1.7", 256, None),
    ("1.3.36.3.3.2.8.1.1.11", 384, None),
    ("1.3.36.3.3.2.8.1.1.13", 512, None),
];

/// The security level OpenSSL gives an elliptic curve of `bits`.
fn ec_security(bits: usize) -> usize {
    match bits {
        512.. => 256,
        384.. => 192,
        256.. => 128,
        224.. => 112,
        160.. => 80,
        _ => bits / 2,
    }
}

/// Whether a SubjectPublicKeyInfo holds an EC key on a named curve the key
/// decoder does not take.
pub fn unsupported_curve(spki: &[u8]) -> bool {
    ec_text(spki).is_some()
}

/// The dump of an EC public key on a named curve the key decoder does not
/// take, from the SubjectPublicKeyInfo's octets.
fn ec_text(spki: &[u8]) -> Option<String> {
    let mut fields = Reader::new(spki).read_sequence().ok()?;
    let mut identifier = fields.read_sequence().ok()?;
    let algorithm: ObjectIdentifier = identifier.read().ok()?;
    if algorithm.to_string() != "1.2.840.10045.2.1" {
        return None;
    }
    let curve: ObjectIdentifier = identifier.read().ok()?;
    let dotted = curve.to_string();
    let &(_, bits, nist) = CURVES.iter().find(|(id, ..)| *id == dotted)?;
    let point = fields.read_element().ok()?;
    let point = point.contents().get(1..)?;
    let mut text = format!(
        "Public-Key: ({bits} bit field, {} bit security level)\npub:\n",
        ec_security(bits)
    );
    let mut lines = Vec::new();
    dump(&mut lines, point, 4, 16);
    text.push_str(&String::from_utf8_lossy(&lines));
    let short = object_name(&curve).map_or_else(|| dotted.clone(), |(short, _)| short.to_string());
    text.push_str(&format!("ASN1 OID: {short}\n"));
    if let Some(nist) = nist {
        text.push_str(&format!("NIST CURVE: {nist}\n"));
    }
    Some(text)
}

/// The trust settings after the signature: `Trusted Uses:`, `Rejected
/// Uses:` and `Alias:`, or `No Trusted Uses.` when there are none.
fn trust_text(out: &mut Vec<u8>, aux: &[u8]) {
    let Some(settings) = TrustSettings::decode(aux) else {
        return;
    };
    let uses = |list: &[ObjectIdentifier]| {
        list.iter()
            .map(long_name)
            .collect::<Vec<String>>()
            .join(", ")
    };
    if settings.trust.is_empty() {
        push_str(out, "No Trusted Uses.\n");
    } else {
        push_str(
            out,
            &format!("Trusted Uses:\n  {}\n", uses(&settings.trust)),
        );
    }
    if settings.reject.is_empty() {
        push_str(out, "No Rejected Uses.\n");
    } else {
        push_str(
            out,
            &format!("Rejected Uses:\n  {}\n", uses(&settings.reject)),
        );
    }
    if let Some(alias) = &settings.alias {
        push_str(out, "Alias: ");
        out.extend_from_slice(alias);
        out.push(b'\n');
    }
    if let Some(key_id) = &settings.key_id {
        push_str(out, "Key Id: ");
        push_str(out, &colon_hex(key_id, true));
        out.push(b'\n');
    }
}

/// The trust settings of a TRUSTED CERTIFICATE (OpenSSL's X509_CERT_AUX):
/// `SEQUENCE { trust SEQUENCE OF OID OPTIONAL, reject [0] SEQUENCE OF OID
/// OPTIONAL, alias UTF8String OPTIONAL, keyid OCTET STRING OPTIONAL,
/// other [1] OPTIONAL }`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustSettings {
    /// The uses the certificate is trusted for.
    pub trust: Vec<ObjectIdentifier>,
    /// The uses it is rejected for.
    pub reject: Vec<ObjectIdentifier>,
    /// Its alias.
    pub alias: Option<Vec<u8>>,
    /// Its key identifier.
    pub key_id: Option<Vec<u8>>,
    /// Whether the trust list was present, even empty.
    pub has_trust: bool,
    /// Whether the reject list was present, even empty.
    pub has_reject: bool,
}

impl TrustSettings {
    /// Reads the settings, or `None` when they do not decode.
    pub fn decode(der: &[u8]) -> Option<Self> {
        let mut outer = Reader::new(der);
        let mut fields = outer.read_sequence().ok()?;
        let mut settings = Self::default();
        if fields.peek_tag().ok()? == Some(Tag::SEQUENCE) {
            let mut list = fields.read_sequence().ok()?;
            settings.has_trust = true;
            while !list.is_empty() {
                settings.trust.push(list.read().ok()?);
            }
        }
        if let Some(mut reject) = fields
            .read_optional_constructed(Tag::context_constructed(0))
            .ok()?
        {
            settings.has_reject = true;
            while !reject.is_empty() {
                settings.reject.push(reject.read().ok()?);
            }
        }
        if fields.peek_tag().ok()? == Some(Tag::UTF8_STRING) {
            settings.alias = Some(fields.read_element().ok()?.contents().to_vec());
        }
        if fields.peek_tag().ok()? == Some(Tag::OCTET_STRING) {
            settings.key_id = Some(fields.read_element().ok()?.contents().to_vec());
        }
        Some(settings)
    }

    /// The settings as DER, empty when there are none.
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = oxi_ssl::asn1::Writer::new();
        writer.sequence(|w| {
            if self.has_trust || !self.trust.is_empty() {
                w.sequence(|w| {
                    for oid in &self.trust {
                        w.write(oid);
                    }
                });
            }
            if self.has_reject || !self.reject.is_empty() {
                w.constructed(Tag::context_constructed(0), |w| {
                    for oid in &self.reject {
                        w.write(oid);
                    }
                });
            }
            if let Some(alias) = &self.alias {
                w.element(Tag::UTF8_STRING, alias);
            }
            if let Some(key_id) = &self.key_id {
                w.element(Tag::OCTET_STRING, key_id);
            }
        });
        writer.into_vec()
    }
}

/// How an extension's value prints, which decides where its newlines go.
enum Shape {
    /// One line: the indent, then the text.
    Line(Vec<u8>),
    /// OpenSSL's name-value list: on one line joined by `, `, or with
    /// `multiline` one item to a line; an empty list prints `<EMPTY>` and
    /// a newline.
    List {
        items: Vec<Vec<u8>>,
        multiline: bool,
    },
    /// Text the printer laid out itself, every line indented already.
    Raw(Vec<u8>),
    /// Nothing at all, not even the indent.
    Nothing,
}

/// One extension as `-text` prints it: its name and criticality, then its
/// value, then a newline.
pub fn extension(out: &mut Vec<u8>, extension: &Extension, width: usize, unknown: Unknown) {
    indent(out, width);
    push_str(out, &long_name(extension.oid()));
    push_str(
        out,
        if extension.critical() {
            ": critical\n"
        } else {
            ": \n"
        },
    );
    let width = width + 4;
    match value(extension, width) {
        Some(Shape::Line(text)) => {
            indent(out, width);
            out.extend(text);
        }
        Some(Shape::List { items, multiline }) => {
            if items.is_empty() {
                indent(out, width);
                push_str(out, "<EMPTY>\n");
            } else if multiline {
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(b'\n');
                    }
                    indent(out, width);
                    out.extend_from_slice(item);
                }
            } else {
                indent(out, width);
                out.extend(items.join(&b", "[..]));
            }
        }
        Some(Shape::Raw(text)) => out.extend(text),
        Some(Shape::Nothing) => {}
        None => unknown_value(out, extension.value(), width, unknown),
    }
    out.push(b'\n');
}

/// An extension with no printer, under `-certopt`'s choice.
fn unknown_value(out: &mut Vec<u8>, value: &[u8], width: usize, unknown: Unknown) {
    match unknown {
        Unknown::Text => {
            indent(out, width);
            out.extend(value.iter().map(|&byte| match byte {
                b'\n' | b'\r' | b' '..=b'~' => byte,
                _ => b'.',
            }));
        }
        Unknown::Error => {
            indent(out, width);
            push_str(out, "<Not Supported>");
        }
        Unknown::Dump => hex_dump(out, value, width),
        Unknown::Parse => {
            if !crate::commands::indented_dump(value, out) {
                unknown_value(out, value, width, Unknown::Text);
            }
        }
    }
}

/// OpenSSL's `BIO_dump_indent`: as many octets to a line as fit beside
/// the indent (sixteen, less one for every four columns of indent past
/// six), their offset, hex with a dash after the eighth, and the printable
/// ones as text.
fn hex_dump(out: &mut Vec<u8>, bytes: &[u8], width: usize) {
    let per_line = 16 - (width - width.min(6)).div_ceil(4);
    for (row, chunk) in bytes.chunks(per_line).enumerate() {
        indent(out, width);
        push_str(out, &format!("{:04x} - ", row * per_line));
        for column in 0..per_line {
            match chunk.get(column) {
                Some(byte) => {
                    let [high, low] = hex_pair(*byte);
                    out.push(high);
                    out.push(low);
                    out.push(if column == 7 { b'-' } else { b' ' });
                }
                None => push_str(out, "   "),
            }
        }
        push_str(out, "  ");
        out.extend(chunk.iter().map(|&byte| match byte {
            b' '..=b'~' => byte,
            _ => b'.',
        }));
        out.push(b'\n');
    }
}

const ID_CE: &str = "2.5.29";

/// The printed value of an extension OpenSSL has a printer for, `None`
/// for one it has none for or whose value does not decode.
fn value(extension: &Extension, width: usize) -> Option<Shape> {
    let dotted = extension.oid().to_string();
    let bytes = extension.value();
    let id = dotted
        .strip_prefix(ID_CE)
        .and_then(|rest| rest.strip_prefix('.'));
    match (id, dotted.as_str()) {
        (Some("19"), _) => basic_constraints(bytes),
        (Some("15"), _) => bit_names(bytes, &KEY_USAGE),
        (Some("37"), _) => extended_key_usage(bytes),
        (Some("14"), _) => {
            let id = single(bytes, Tag::OCTET_STRING)?;
            Some(Shape::Line(colon_hex(id, true).into_bytes()))
        }
        (Some("35"), _) => authority_key_identifier(bytes),
        (Some("17" | "18"), _) => {
            let names = general_names(&mut whole_sequence(bytes)?)?;
            let items = names
                .iter()
                .map(|name| alt_name(name))
                .collect::<Option<_>>()?;
            Some(Shape::List {
                items,
                multiline: false,
            })
        }
        (Some("30"), _) => name_constraints(bytes, width),
        (Some("32"), _) => certificate_policies(bytes, width),
        (Some("33"), _) => policy_mappings(bytes),
        (Some("36"), _) => policy_constraints(bytes),
        (Some("54"), _) => {
            let number = single(bytes, Tag::INTEGER)?;
            Some(Shape::Line(integer_decimal(number).into_bytes()))
        }
        (Some("31" | "46"), _) => distribution_points(bytes, width),
        (Some("20" | "27"), _) => {
            let number = single(bytes, Tag::INTEGER)?;
            Some(Shape::Line(crl_number(number).into_bytes()))
        }
        (Some("21"), _) => {
            let code = single(bytes, Tag::ENUMERATED)?;
            Some(Shape::Line(reason_code(code)?.as_bytes().to_vec()))
        }
        (Some("24"), _) => {
            let time = Time::decode(&mut Reader::new(bytes)).ok()?;
            Some(Shape::Line(
                time_text(&time, DateFormat::Rfc822).into_bytes(),
            ))
        }
        (Some("23"), _) => {
            let oid = Reader::new(bytes).read::<ObjectIdentifier>().ok()?;
            Some(Shape::Line(long_name(&oid).into_bytes()))
        }
        (Some("28"), _) => issuing_distribution_point(bytes, width),
        (Some("29"), _) => {
            let names = general_names(&mut whole_sequence(bytes)?)?;
            let items = names
                .iter()
                .map(|name| alt_name(name))
                .collect::<Option<_>>()?;
            Some(Shape::List {
                items,
                multiline: false,
            })
        }
        (_, "1.3.6.1.5.5.7.1.1" | "1.3.6.1.5.5.7.1.11") => access_descriptions(bytes),
        (_, "2.16.840.1.113730.1.1") => bit_names(bytes, &NS_CERT_TYPE),
        (
            _,
            "2.16.840.1.113730.1.13"
            | "2.16.840.1.113730.1.2"
            | "2.16.840.1.113730.1.3"
            | "2.16.840.1.113730.1.4"
            | "2.16.840.1.113730.1.7"
            | "2.16.840.1.113730.1.8"
            | "2.16.840.1.113730.1.12",
        ) => Some(Shape::Line(single(bytes, Tag::IA5_STRING)?.to_vec())),
        (_, "1.3.6.1.5.5.7.48.1.5") => {
            single(bytes, Tag::NULL)?;
            Some(Shape::Nothing)
        }
        (_, "1.3.6.1.5.5.7.1.24") => tls_feature(bytes),
        (_, "1.3.6.1.4.1.11129.2.4.3") => {
            single(bytes, Tag::NULL)?;
            Some(Shape::Line(b"NULL".to_vec()))
        }
        _ => None,
    }
}

/// The contents of the element `bytes` start with, when it is tagged
/// `tag`. Octets after it are ignored, as the oracle ignores them.
fn single(bytes: &[u8], tag: Tag) -> Option<&[u8]> {
    let element = Reader::new(bytes).read_element().ok()?;
    (element.tag() == tag).then_some(element.contents())
}

/// A reader over the contents of the SEQUENCE `bytes` start with, octets
/// after it ignored.
fn whole_sequence(bytes: &[u8]) -> Option<Reader<'_>> {
    Reader::new(bytes).read_sequence().ok()
}

fn basic_constraints(bytes: &[u8]) -> Option<Shape> {
    let mut fields = whole_sequence(bytes)?;
    let mut ca = false;
    if fields.peek_tag().ok()? == Some(Tag::BOOLEAN) {
        let element = fields.read_element().ok()?;
        ca = element.contents().first().is_some_and(|&byte| byte != 0);
    }
    let mut items = vec![format!("CA:{}", if ca { "TRUE" } else { "FALSE" }).into_bytes()];
    if fields.peek_tag().ok()? == Some(Tag::INTEGER) {
        let number = fields.read_element().ok()?;
        items.push(format!("pathlen:{}", integer_decimal(number.contents())).into_bytes());
    }
    fields.finish().ok()?;
    Some(Shape::List {
        items,
        multiline: false,
    })
}

const KEY_USAGE: [&str; 9] = [
    "Digital Signature",
    "Non Repudiation",
    "Key Encipherment",
    "Data Encipherment",
    "Key Agreement",
    "Certificate Sign",
    "CRL Sign",
    "Encipher Only",
    "Decipher Only",
];

const NS_CERT_TYPE: [&str; 8] = [
    "SSL Client",
    "SSL Server",
    "S/MIME",
    "Object Signing",
    "Unused",
    "SSL CA",
    "S/MIME CA",
    "Object Signing CA",
];

const REASONS: [&str; 9] = [
    "Unused",
    "Key Compromise",
    "CA Compromise",
    "Affiliation Changed",
    "Superseded",
    "Cessation Of Operation",
    "Certificate Hold",
    "Privilege Withdrawn",
    "AA Compromise",
];

/// The names of the bits a BIT STRING's contents set, in bit order.
fn set_bits(contents: &[u8], names: &[&'static str]) -> Option<Vec<&'static str>> {
    let (&unused, bits) = contents.split_first()?;
    if unused > 7 {
        return None;
    }
    Some(
        names
            .iter()
            .enumerate()
            .filter(|(bit, _)| {
                bits.get(bit / 8)
                    .is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0)
            })
            .map(|(_, name)| *name)
            .collect(),
    )
}

fn bit_names(bytes: &[u8], names: &[&'static str]) -> Option<Shape> {
    let set = set_bits(single(bytes, Tag::BIT_STRING)?, names)?;
    if set.is_empty() {
        return None;
    }
    Some(Shape::List {
        items: set.iter().map(|name| name.as_bytes().to_vec()).collect(),
        multiline: false,
    })
}

fn extended_key_usage(bytes: &[u8]) -> Option<Shape> {
    let mut list = whole_sequence(bytes)?;
    let mut items = Vec::new();
    while !list.is_empty() {
        items.push(long_name(&list.read::<ObjectIdentifier>().ok()?).into_bytes());
    }
    if items.is_empty() {
        return None;
    }
    Some(Shape::List {
        items,
        multiline: false,
    })
}

fn authority_key_identifier(bytes: &[u8]) -> Option<Shape> {
    let mut fields = whole_sequence(bytes)?;
    let mut items = Vec::new();
    let mut key_id = None;
    if fields.peek_tag().ok()? == Some(Tag::context(0)) {
        key_id = Some(fields.read_element().ok()?);
        items.push(Vec::new());
    }
    if fields.peek_tag().ok()? == Some(Tag::context_constructed(1)) {
        let mut names = fields.read_constructed(Tag::context_constructed(1)).ok()?;
        for name in general_names(&mut names)? {
            items.push(alt_name(&name)?);
        }
    }
    if fields.peek_tag().ok()? == Some(Tag::context(2)) {
        let number = fields.read_element().ok()?;
        items.push(format!("serial:{}", integer_decimal(number.contents())).into_bytes());
    }
    fields.finish().ok()?;
    if items.is_empty() {
        return None;
    }
    if let Some(id) = key_id {
        let prefix = if items.len() > 1 { "keyid:" } else { "" };
        items[0] = format!("{prefix}{}", colon_hex(id.contents(), true)).into_bytes();
    }
    Some(Shape::List {
        items,
        multiline: true,
    })
}

/// One GeneralName, kept as its tag and contents so any value prints.
struct GeneralName<'a> {
    tag: Tag,
    contents: &'a [u8],
}

fn general_names<'a>(reader: &mut Reader<'a>) -> Option<Vec<GeneralName<'a>>> {
    let mut names = Vec::new();
    while !reader.is_empty() {
        names.push(general_name(reader.read_element().ok()?)?);
    }
    Some(names)
}

fn general_name(element: Element<'_>) -> Option<GeneralName<'_>> {
    let tag = element.tag();
    if tag.class() != Class::ContextSpecific || tag.number() > 8 {
        return None;
    }
    let constructed = matches!(tag.number(), 0 | 3 | 4 | 5);
    if tag.is_constructed() != constructed {
        return None;
    }
    Some(GeneralName {
        tag,
        contents: element.contents(),
    })
}

/// The text after `IP Address:`: dotted IPv4, eight groups of IPv6 in
/// upper case, or the length the address must not have.
fn ip_text(octets: &[u8]) -> String {
    match octets.len() {
        4 => format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
        16 => octets
            .chunks(2)
            .map(|pair| format!("{:X}", u16::from_be_bytes([pair[0], pair[1]])))
            .collect::<Vec<_>>()
            .join(":"),
        length => format!("<invalid length={length}>"),
    }
}

/// The directory name inside a `[4]`, or `None` when it does not decode.
fn directory_name(contents: &[u8]) -> Option<Name> {
    let mut reader = Reader::new(contents);
    let name = Name::decode(&mut reader).ok()?;
    reader.finish().ok()?;
    Some(name)
}

/// The otherName types OpenSSL prints the value of: their names, and the
/// string type each value must have.
const OTHER_NAMES: [(&str, &str, Option<Tag>); 7] = [
    ("1.3.6.1.4.1.311.20.2.3", "UPN", Some(Tag::UTF8_STRING)),
    (
        "1.3.6.1.5.5.7.8.9",
        "SmtpUTF8Mailbox",
        Some(Tag::UTF8_STRING),
    ),
    ("1.3.6.1.5.5.7.8.8", "NAIRealm", Some(Tag::UTF8_STRING)),
    ("1.3.6.1.5.5.7.8.5", "XmppAddr", Some(Tag::UTF8_STRING)),
    ("1.3.6.1.5.5.7.8.7", "SRVName", Some(Tag::IA5_STRING)),
    ("1.3.6.1.5.5.7.8.3", "Permanent Identifier", None),
    ("1.3.6.1.5.5.7.8.4", "Hardware Module Name", None),
];

/// The two ways the oracle prints a GeneralName. Alternative names, key
/// identifier issuers and access locations print each name as an item of a
/// list; distribution points and name constraints print each on a line of
/// its own, with other rules for strings, directory names and otherNames.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Item,
    Line,
}

fn other_name(contents: &[u8], form: Form) -> Option<Vec<u8>> {
    let mut fields = Reader::new(contents);
    let type_id: ObjectIdentifier = fields.read().ok()?;
    let mut explicit = fields.read_explicit(0).ok()?;
    let value = explicit.read_element().ok()?;
    explicit.finish().ok()?;
    fields.finish().ok()?;
    let dotted = type_id.to_string();
    let known = OTHER_NAMES.iter().find(|(id, _, _)| *id == dotted);
    if form == Form::Line {
        // A line prints a known type's value up to its first NUL, and
        // anything else as unsupported.
        let mut text = b"othername:".to_vec();
        match known {
            Some((_, name, Some(tag))) if value.tag() == *tag => {
                push_str(&mut text, name);
                text.push(b':');
                let octets = value.contents();
                let end = octets.iter().position(|&octet| octet == 0);
                text.extend_from_slice(&octets[..end.unwrap_or(octets.len())]);
            }
            _ => push_str(&mut text, "<unsupported>"),
        }
        return Some(text);
    }
    let mut text = b"othername: ".to_vec();
    match known {
        Some((_, name, Some(tag))) => {
            // A known type's value of another string type, or holding a NUL,
            // stops the whole extension from printing.
            if value.tag() != *tag || value.contents().contains(&0) {
                return None;
            }
            push_str(&mut text, name);
            text.push(b':');
            text.extend_from_slice(value.contents());
        }
        Some((_, name, None)) => {
            push_str(&mut text, name);
            push_str(&mut text, ":<unsupported>");
        }
        None => {
            push_str(&mut text, &dotted);
            text.push(b':');
            if value.tag() == Tag::UTF8_STRING && !value.contents().contains(&0) {
                text.extend_from_slice(value.contents());
            } else {
                push_str(&mut text, "<unsupported>");
            }
        }
    }
    Some(text)
}

/// Whether an EDIPartyName decodes: an optional `[0]` name assigner and a
/// `[1]` party name, each an explicitly tagged DirectoryString. The oracle
/// reads these strings in BER's constructed form too, which the DER reader
/// refuses, so the octets are split here.
fn edi_party_name(contents: &[u8]) -> Option<()> {
    let (mut tag, mut inner, mut rest) = ber_element(contents)?;
    if tag == 0xa0 {
        directory_string(inner)?;
        (tag, inner, rest) = ber_element(rest)?;
    }
    (tag == 0xa1 && rest.is_empty()).then_some(())?;
    directory_string(inner)
}

/// One DirectoryString filling an explicit tag's contents: a TeletexString
/// (20), PrintableString (19), UniversalString (28), UTF8String (12) or
/// BMPString (30), the last two whole characters long, in either form.
fn directory_string(contents: &[u8]) -> Option<()> {
    let (tag, inner, rest) = ber_element(contents)?;
    if !rest.is_empty() || tag & 0xc0 != 0 {
        return None;
    }
    let width = match tag & 0x1f {
        20 | 19 | 12 => 1,
        28 => 4,
        30 => 2,
        _ => return None,
    };
    let length = if tag & 0x20 == 0 {
        inner.len()
    } else {
        segments_length(inner, STRING_LAYERS - 1)?
    };
    length.is_multiple_of(width).then_some(())
}

/// How many constructed layers a string may have, as 4.1.1 reads them.
const STRING_LAYERS: usize = 6;

/// The octets of a constructed string's segments joined, whatever their
/// tags, or `None` past `layers` more constructed layers.
fn segments_length(mut segments: &[u8], layers: usize) -> Option<usize> {
    let mut length = 0;
    while !segments.is_empty() {
        let (tag, inner, rest) = ber_element(segments)?;
        length += if tag & 0x20 == 0 {
            inner.len()
        } else {
            segments_length(inner, layers.checked_sub(1)?)?
        };
        segments = rest;
    }
    Some(length)
}

/// The first element of `input` with a one-octet identifier and a definite
/// length: its identifier octet, its contents and what follows it.
fn ber_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let (octets, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let length = octets
                .iter()
                .fold(0_usize, |length, &octet| length << 8 | usize::from(octet));
            (length, rest)
        }
        _ => return None,
    };
    let (contents, rest) = rest.split_at_checked(length)?;
    Some((tag, contents, rest))
}

/// An IA5String as a line prints it: printable ASCII, newline and carriage
/// return as they are, any other octet as a dot.
fn line_string(octets: &[u8]) -> Vec<u8> {
    octets
        .iter()
        .map(|&octet| match octet {
            b' '..=b'~' | b'\n' | b'\r' => octet,
            _ => b'.',
        })
        .collect()
}

/// A GeneralName as an alternative name list prints it.
fn alt_name(name: &GeneralName<'_>) -> Option<Vec<u8>> {
    general_name_text(name, Form::Item)
}

/// A GeneralName in one of the oracle's two forms.
fn general_name_text(name: &GeneralName<'_>, form: Form) -> Option<Vec<u8>> {
    let mut text = Vec::new();
    match name.tag.number() {
        0 => return other_name(name.contents, form),
        1 => text.extend_from_slice(b"email:"),
        2 => text.extend_from_slice(b"DNS:"),
        3 => return Some(b"X400Name:<unsupported>".to_vec()),
        4 => {
            let directory = directory_name(name.contents)?;
            text.extend_from_slice(b"DirName:");
            text.extend(match form {
                Form::Item => directory.print(NameFlags::COMPAT, NameContext::Field),
                Form::Line => directory.print(NameFlags::ONELINE, NameContext::Indented(0)),
            });
            return Some(text);
        }
        5 => {
            edi_party_name(name.contents)?;
            return Some(b"EdiPartyName:<unsupported>".to_vec());
        }
        6 => text.extend_from_slice(b"URI:"),
        7 => {
            push_str(&mut text, &format!("IP Address:{}", ip_text(name.contents)));
            return Some(text);
        }
        _ => {
            let oid = <ObjectIdentifier as oxi_ssl::asn1::Primitive>::decode(name.contents);
            push_str(
                &mut text,
                &format!("Registered ID:{}", long_name(&oid.ok()?)),
            );
            return Some(text);
        }
    }
    match form {
        // An item holding a NUL does not print, and neither does its
        // extension, as with the oracle.
        Form::Item if name.contents.contains(&0) => return None,
        Form::Item => text.extend_from_slice(name.contents),
        Form::Line => text.extend(line_string(name.contents)),
    }
    Some(text)
}

/// A GeneralName as a name constraint prints it: an address with its mask,
/// anything else as a line.
fn constraint_name(name: &GeneralName<'_>) -> Option<Vec<u8>> {
    if name.tag.number() != 7 {
        return general_name_text(name, Form::Line);
    }
    // An address and its mask, halves of eight or 32 octets; any other
    // length prints whole, with an empty mask.
    let octets = name.contents;
    let split = if octets.len() == 8 || octets.len() == 32 {
        octets.len() / 2
    } else {
        octets.len()
    };
    let text = format!(
        "IP:{}/{}",
        ip_text(&octets[..split]),
        ip_text(&octets[split..])
    );
    Some(text.into_bytes())
}

fn name_constraints(bytes: &[u8], width: usize) -> Option<Shape> {
    let mut fields = whole_sequence(bytes)?;
    let mut out = Vec::new();
    let mut listed = false;
    for (number, title) in [(0, "Permitted"), (1, "Excluded")] {
        let Some(mut trees) = fields
            .read_optional_constructed(Tag::context_constructed(number))
            .ok()?
        else {
            continue;
        };
        // Lists present are separated by a newline even when the first is
        // empty, which prints nothing else.
        if listed {
            out.push(b'\n');
        }
        listed = true;
        if trees.is_empty() {
            continue;
        }
        indent(&mut out, width);
        push_str(&mut out, &format!("{title}:\n"));
        let mut first = true;
        while !trees.is_empty() {
            let mut subtree = trees.read_sequence().ok()?;
            let base = general_name(subtree.read_element().ok()?)?;
            if !first {
                out.push(b'\n');
            }
            first = false;
            indent(&mut out, width + 2);
            out.extend(constraint_name(&base)?);
        }
    }
    fields.finish().ok()?;
    Some(Shape::Raw(out))
}

fn certificate_policies(bytes: &[u8], width: usize) -> Option<Shape> {
    let mut list = whole_sequence(bytes)?;
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let line = |depth: usize, text: &[u8]| {
        let mut line = vec![b' '; width + depth];
        line.extend_from_slice(text);
        line
    };
    while !list.is_empty() {
        let mut policy = list.read_sequence().ok()?;
        let id: ObjectIdentifier = policy.read().ok()?;
        lines.push(line(0, format!("Policy: {}", long_name(&id)).as_bytes()));
        if !policy.is_empty() {
            let mut qualifiers = policy.read_sequence().ok()?;
            while !qualifiers.is_empty() {
                let mut qualifier = qualifiers.read_sequence().ok()?;
                let kind: ObjectIdentifier = qualifier.read().ok()?;
                match kind.to_string().as_str() {
                    "1.3.6.1.5.5.7.2.1" => {
                        let uri = qualifier.read_element().ok()?;
                        let mut text = b"CPS: ".to_vec();
                        text.extend_from_slice(uri.contents());
                        lines.push(line(2, &text));
                    }
                    "1.3.6.1.5.5.7.2.2" => {
                        lines.push(line(2, b"User Notice:"));
                        let mut notice = qualifier.read_sequence().ok()?;
                        notice_lines(&mut notice, &mut lines, &line)?;
                    }
                    _ => {
                        let text = format!("Unknown Qualifier: {}", long_name(&kind));
                        lines.push(line(4, text.as_bytes()));
                    }
                }
            }
        }
    }
    Some(Shape::Raw(lines.join(&b'\n')))
}

fn notice_lines(
    notice: &mut Reader<'_>,
    lines: &mut Vec<Vec<u8>>,
    line: &dyn Fn(usize, &[u8]) -> Vec<u8>,
) -> Option<()> {
    if notice.peek_tag().ok()? == Some(Tag::SEQUENCE) {
        let mut reference = notice.read_sequence().ok()?;
        let organization = reference.read_element().ok()?;
        let mut text = b"Organization: ".to_vec();
        text.extend(display_text(&organization)?);
        lines.push(line(4, &text));
        let mut numbers = reference.read_sequence().ok()?;
        let mut values = Vec::new();
        while !numbers.is_empty() {
            let number = numbers.read_element().ok()?;
            if number.tag() != Tag::INTEGER {
                return None;
            }
            values.push(integer_decimal(number.contents()));
        }
        let label = if values.len() == 1 {
            "Number"
        } else {
            "Numbers"
        };
        lines.push(line(
            4,
            format!("{label}: {}", values.join(", ")).as_bytes(),
        ));
    }
    if !notice.is_empty() {
        let explicit = notice.read_element().ok()?;
        let mut text = b"Explicit Text: ".to_vec();
        text.extend(display_text(&explicit)?);
        lines.push(line(4, &text));
    }
    notice.is_empty().then_some(())
}

/// A DisplayText's octets up to the first NUL, as C's `%s` prints them,
/// whatever its type: a BMPString's text, whose first octet is usually
/// zero, prints as nothing.
fn display_text(element: &Element<'_>) -> Option<Vec<u8>> {
    let contents = element.contents();
    let end = contents
        .iter()
        .position(|&octet| octet == 0)
        .unwrap_or(contents.len());
    Some(contents[..end].to_vec())
}

fn policy_mappings(bytes: &[u8]) -> Option<Shape> {
    let mut list = whole_sequence(bytes)?;
    let mut items = Vec::new();
    while !list.is_empty() {
        let mut mapping = list.read_sequence().ok()?;
        let issuer: ObjectIdentifier = mapping.read().ok()?;
        let subject: ObjectIdentifier = mapping.read().ok()?;
        items.push(format!("{}:{}", long_name(&issuer), long_name(&subject)).into_bytes());
    }
    if items.is_empty() {
        return None;
    }
    Some(Shape::List {
        items,
        multiline: false,
    })
}

fn policy_constraints(bytes: &[u8]) -> Option<Shape> {
    let mut fields = whole_sequence(bytes)?;
    let mut items = Vec::new();
    for (number, label) in [
        (0, "Require Explicit Policy"),
        (1, "Inhibit Policy Mapping"),
    ] {
        if fields.peek_tag().ok()? == Some(Tag::context(number)) {
            let value = fields.read_element().ok()?;
            items.push(format!("{label}:{}", integer_decimal(value.contents())).into_bytes());
        }
    }
    fields.finish().ok()?;
    if items.is_empty() {
        return None;
    }
    Some(Shape::List {
        items,
        multiline: false,
    })
}

/// The access methods OpenSSL names in an access description.
fn access_method(method: &ObjectIdentifier) -> String {
    long_name(method)
}

fn access_descriptions(bytes: &[u8]) -> Option<Shape> {
    let mut list = whole_sequence(bytes)?;
    let mut items = Vec::new();
    while !list.is_empty() {
        let mut description = list.read_sequence().ok()?;
        let method: ObjectIdentifier = description.read().ok()?;
        let names = general_names(&mut description)?;
        let [name] = names.as_slice() else {
            return None;
        };
        let mut item = format!("{} - ", access_method(&method)).into_bytes();
        item.extend(alt_name(name)?);
        items.push(item);
    }
    if items.is_empty() {
        return None;
    }
    Some(Shape::List {
        items,
        multiline: true,
    })
}

fn tls_feature(bytes: &[u8]) -> Option<Shape> {
    let mut list = whole_sequence(bytes)?;
    let mut items = Vec::new();
    while !list.is_empty() {
        let number = list.read_element().ok()?;
        if number.tag() != Tag::INTEGER {
            return None;
        }
        let text = match number.contents() {
            [5] => "status_request".to_string(),
            [17] => "status_request_v2".to_string(),
            other => integer_decimal(other),
        };
        items.push(text.into_bytes());
    }
    if items.is_empty() {
        return None;
    }
    Some(Shape::List {
        items,
        multiline: false,
    })
}

fn distribution_points(bytes: &[u8], width: usize) -> Option<Shape> {
    let mut list = whole_sequence(bytes)?;
    let mut out = Vec::new();
    let mut first = true;
    while !list.is_empty() {
        let mut point = list.read_sequence().ok()?;
        if !first {
            out.push(b'\n');
        }
        first = false;
        if let Some(mut name) = point.read_optional_explicit(0).ok()? {
            let element = name.read_element().ok()?;
            match element.tag() {
                tag if tag == Tag::context_constructed(0) => {
                    indent(&mut out, width);
                    push_str(&mut out, "Full Name:\n");
                    for general in general_names(&mut Reader::new(element.contents()))? {
                        indent(&mut out, width + 2);
                        out.extend(general_name_text(&general, Form::Line)?);
                        out.push(b'\n');
                    }
                }
                tag if tag == Tag::context_constructed(1) => {
                    let rdn = relative_name(element.contents())?;
                    indent(&mut out, width);
                    push_str(&mut out, "Relative Name:\n");
                    indent(&mut out, width + 2);
                    out.extend(rdn.print(NameFlags::ONELINE, NameContext::Indented(0)));
                    out.push(b'\n');
                }
                _ => return None,
            }
        }
        if point.peek_tag().ok()? == Some(Tag::context(1)) {
            let reasons = point.read_element().ok()?;
            let names = set_bits(reasons.contents(), &REASONS)?;
            indent(&mut out, width);
            push_str(&mut out, "Reasons:\n");
            indent(&mut out, width + 2);
            push_str(&mut out, &names.join(", "));
            out.push(b'\n');
        }
        if let Some(mut issuer) = point
            .read_optional_constructed(Tag::context_constructed(2))
            .ok()?
        {
            indent(&mut out, width);
            push_str(&mut out, "CRL Issuer:\n");
            let names = general_names(&mut issuer)?;
            for (index, name) in names.iter().enumerate() {
                if index > 0 {
                    out.push(b'\n');
                }
                indent(&mut out, width + 2);
                out.extend(general_name_text(name, Form::Line)?);
            }
        }
        point.finish().ok()?;
    }
    Some(Shape::Raw(out))
}

/// The CRL reason code a CRLReason's contents give, by OpenSSL's name.
fn reason_code(contents: &[u8]) -> Option<&'static str> {
    const NAMES: [&str; 11] = [
        "Unspecified",
        "Key Compromise",
        "CA Compromise",
        "Affiliation Changed",
        "Superseded",
        "Cessation Of Operation",
        "Certificate Hold",
        "",
        "Remove From CRL",
        "Privilege Withdrawn",
        "AA Compromise",
    ];
    let [code] = contents else {
        return None;
    };
    NAMES
        .get(usize::from(*code))
        .copied()
        .filter(|name| !name.is_empty())
}

/// The issuingDistributionPoint (RFC 5280 section 5.2.5): the point's
/// name as a distribution point prints it, then a line for each flag and
/// the reasons it covers.
fn issuing_distribution_point(bytes: &[u8], width: usize) -> Option<Shape> {
    let mut fields = whole_sequence(bytes)?;
    let mut out = Vec::new();
    if let Some(mut name) = fields.read_optional_explicit(0).ok()? {
        let element = name.read_element().ok()?;
        match element.tag() {
            tag if tag == Tag::context_constructed(0) => {
                indent(&mut out, width);
                push_str(&mut out, "Full Name:\n");
                for general in general_names(&mut Reader::new(element.contents()))? {
                    indent(&mut out, width + 2);
                    out.extend(general_name_text(&general, Form::Line)?);
                    out.push(b'\n');
                }
            }
            tag if tag == Tag::context_constructed(1) => {
                let rdn = relative_name(element.contents())?;
                indent(&mut out, width);
                push_str(&mut out, "Relative Name:\n");
                indent(&mut out, width + 2);
                out.extend(rdn.print(NameFlags::ONELINE, NameContext::Indented(0)));
                out.push(b'\n');
            }
            _ => return None,
        }
    }
    let flag = |fields: &mut Reader<'_>, number: u32| -> Option<bool> {
        if fields.peek_tag().ok()? != Some(Tag::context(number)) {
            return Some(false);
        }
        let element = fields.read_element().ok()?;
        Some(element.contents().first().is_some_and(|&byte| byte != 0))
    };
    let line = |out: &mut Vec<u8>, text: &str| {
        indent(out, width);
        push_str(out, text);
        out.push(b'\n');
    };
    if flag(&mut fields, 1)? {
        line(&mut out, "Only User Certificates");
    }
    if flag(&mut fields, 2)? {
        line(&mut out, "Only CA Certificates");
    }
    if fields.peek_tag().ok()? == Some(Tag::context(3)) {
        let reasons = fields.read_element().ok()?;
        let names = set_bits(reasons.contents(), &REASONS)?;
        line(&mut out, "Only Some Reasons:");
        indent(&mut out, width + 2);
        push_str(&mut out, &names.join(", "));
        out.push(b'\n');
    }
    if flag(&mut fields, 4)? {
        line(&mut out, "Indirect CRL");
    }
    if flag(&mut fields, 5)? {
        line(&mut out, "Only Attribute Certificates");
    }
    fields.finish().ok()?;
    if out.is_empty() {
        indent(&mut out, width);
        push_str(&mut out, "<EMPTY>\n");
    }
    Some(Shape::Raw(out))
}

/// A RelativeDistinguishedName's contents as a one-RDN name.
fn relative_name(contents: &[u8]) -> Option<Name> {
    let mut der = vec![0x31];
    push_length(&mut der, contents.len());
    der.extend_from_slice(contents);
    let mut sequence = vec![0x30];
    push_length(&mut sequence, der.len());
    sequence.extend(der);
    Name::from_der(&sequence).ok()
}

fn push_length(out: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        out.push(length as u8);
        return;
    }
    let octets: Vec<u8> = length
        .to_be_bytes()
        .into_iter()
        .skip_while(|&byte| byte == 0)
        .collect();
    out.push(0x80 | octets.len() as u8);
    out.extend(octets);
}

/// The `-dates`, `-startdate` and `-enddate` text of a validity end.
pub fn time_text(time: &Time, format: DateFormat) -> String {
    date(&time.date_time(), format)
}

#[cfg(test)]
mod tests {
    use super::{
        CertOpt, Form, GeneralName, Shape, crl_number, distribution_points, edi_party_name,
        general_name_text, integer_decimal, integer_hex, ip_text, name_constraints,
    };
    use oxi_ssl::asn1::Tag;

    // As the oracle prints a CRL number: in decimal up to 128 bits, in hex
    // past them; and an entry's serial number in hex, `00` for zero.
    #[test]
    fn crl_numbers_and_serials_print_as_the_oracles() {
        let mut wide = vec![0x7f];
        wide.extend([0xff; 15]);
        assert_eq!(crl_number(&wide), "170141183460469231731687303715884105727");
        let mut wider = vec![0x01];
        wider.extend([0; 16]);
        assert_eq!(crl_number(&wider), "0x0100000000000000000000000000000000");
        assert_eq!(crl_number(&[0x04]), "4");
        assert_eq!(integer_hex(&[0]), b"00");
        assert_eq!(integer_hex(&[0x01, 0x00]), b"0100");
        assert_eq!(integer_hex(&[0xff]), b"-01");
    }

    // As the oracle's -certopt and -reqopt read a list: words in any case,
    // values after `:` ignored, and a list with an empty item or value
    // taken as nothing at all.
    #[test]
    fn option_lists_read_as_the_oracles() {
        fn applied(text: &str) -> Result<CertOpt, &str> {
            let mut opt = CertOpt::default();
            opt.apply(text).map(|()| opt)
        }
        let version = CertOpt {
            no_version: true,
            ..CertOpt::default()
        };
        for text in ["NO_Version", " no_version ", "no_version:x"] {
            assert_eq!(applied(text), Ok(version), "{text}");
        }
        for text in [
            "",
            "  ",
            ",",
            "no_version,",
            "no_version,,no_serial",
            "no_version:",
            ":x",
        ] {
            assert_eq!(applied(text), Ok(CertOpt::default()), "{text}");
        }
        assert_eq!(applied("no_version,bogus"), Err("bogus"));
        assert_eq!(
            applied("no_attributes").map(|opt| opt.no_attributes),
            Ok(true)
        );
    }

    #[test]
    fn integers_print_in_decimal_at_any_size() {
        assert_eq!(integer_decimal(&[0x01, 0x00]), "256");
        assert_eq!(integer_decimal(&[0xff]), "-1");
        assert_eq!(integer_decimal(&[0x80]), "-128");
        assert_eq!(
            integer_decimal(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            "4722366482869645213696"
        );
        assert_eq!(integer_decimal(&[0x00]), "0");
    }

    #[test]
    fn addresses_print_as_the_oracle_prints_them() {
        assert_eq!(ip_text(&[192, 0, 2, 1]), "192.0.2.1");
        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[15] = 1;
        assert_eq!(ip_text(&v6), "2001:0:0:0:0:0:0:1");
        assert_eq!(ip_text(&[1, 2]), "<invalid length=2>");
    }

    /// One DER element, its length in one or two octets.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let length = u8::try_from(body.len()).unwrap_or(0);
        let mut out = if length < 0x80 {
            vec![tag, length]
        } else {
            vec![tag, 0x81, length]
        };
        out.extend_from_slice(body);
        out
    }

    fn both(number: u32, contents: &[u8]) -> (Option<String>, Option<String>) {
        let constructed = matches!(number, 0 | 3 | 4 | 5);
        let tag = if constructed {
            Tag::context_constructed(number)
        } else {
            Tag::context(number)
        };
        let name = GeneralName { tag, contents };
        let text = |form| {
            general_name_text(&name, form).map(|text| String::from_utf8_lossy(&text).into_owned())
        };
        (text(Form::Item), text(Form::Line))
    }

    #[test]
    fn a_line_prints_names_as_distribution_points_do() {
        let common_name = [0x06, 0x03, 0x55, 0x04, 0x03];
        let organization = [0x06, 0x03, 0x55, 0x04, 0x0a];
        let mut rdns = tlv(
            0x31,
            &tlv(0x30, &[&common_name[..], &tlv(0x0c, b"A")].concat()),
        );
        rdns.extend(tlv(
            0x31,
            &tlv(0x30, &[&organization[..], &tlv(0x0c, b"B, C")].concat()),
        ));
        assert_eq!(
            both(4, &tlv(0x30, &rdns)),
            (
                Some("DirName:/CN=A/O=B, C".into()),
                Some("DirName:CN = A, O = \"B, C\"".into())
            )
        );
        assert_eq!(
            both(6, b"u\0x\t\r~\x7f"),
            (None, Some("URI:u.x.\r~.".into()))
        );
        assert_eq!(
            both(2, b"d\xe9"),
            (Some("DNS:d\u{fffd}".into()), Some("DNS:d.".into()))
        );
        let upn = [
            0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        ];
        let named = |value: &[u8]| [&upn[..], &tlv(0xa0, value)].concat();
        assert_eq!(
            both(0, &named(&tlv(0x0c, b"u@x\0y"))),
            (None, Some("othername:UPN:u@x".into()))
        );
        assert_eq!(
            both(0, &named(&tlv(0x0c, b"u@x"))),
            (
                Some("othername: UPN:u@x".into()),
                Some("othername:UPN:u@x".into())
            )
        );
        assert_eq!(
            both(0, &named(&tlv(0x16, b"u@x"))),
            (None, Some("othername:<unsupported>".into()))
        );
        let unknown =
            |value: &[u8]| [&[0x06, 0x03, 0x2a, 0x03, 0x04][..], &tlv(0xa0, value)].concat();
        assert_eq!(
            both(0, &unknown(&tlv(0x0c, b"v"))),
            (
                Some("othername: 1.2.3.4:v".into()),
                Some("othername:<unsupported>".into())
            )
        );
        assert_eq!(
            both(0, &unknown(&tlv(0x0c, b"v\0"))).0,
            Some("othername: 1.2.3.4:<unsupported>".into())
        );
        let edi = tlv(0xa1, &tlv(0x0c, b"x"));
        assert_eq!(
            both(5, &edi),
            (
                Some("EdiPartyName:<unsupported>".into()),
                Some("EdiPartyName:<unsupported>".into())
            )
        );
    }

    #[test]
    fn edi_party_names_decode_as_the_oracle_reads_them() {
        let party = |string: Vec<u8>| tlv(0xa1, &string);
        let assigner = tlv(0xa0, &tlv(0x13, b"n"));
        assert!(edi_party_name(&party(tlv(0x0c, b"x"))).is_some());
        assert!(edi_party_name(&party(tlv(0x0c, &[b'x'; 200]))).is_some());
        assert!(edi_party_name(&party(tlv(0x3e, &tlv(0x1e, &[0; 200])))).is_some());
        assert!(edi_party_name(&[assigner.clone(), party(tlv(0x14, b"x"))].concat()).is_some());
        assert!(edi_party_name(&assigner).is_none());
        assert!(edi_party_name(&[party(tlv(0x0c, b"x")), assigner.clone()].concat()).is_none());
        assert!(
            edi_party_name(&[tlv(0xa0, &tlv(0x16, b"n")), party(tlv(0x0c, b"x"))].concat())
                .is_none()
        );
        assert!(edi_party_name(&party(tlv(0x16, b"x"))).is_none());
        assert!(edi_party_name(&party(tlv(0x8c, b"x"))).is_none());
        assert!(edi_party_name(&party(tlv(0x4c, b"x"))).is_none());
        assert_eq!(both(5, &party(tlv(0x16, b"x"))), (None, None));
        assert!(edi_party_name(&tlv(0x81, &tlv(0x0c, b"x"))).is_none());
        assert!(edi_party_name(&party(tlv(0x1e, b"\0x"))).is_some());
        assert!(edi_party_name(&party(tlv(0x1e, b"x"))).is_none());
        assert!(edi_party_name(&party(tlv(0x1c, b"\0\0\0x"))).is_some());
        assert!(edi_party_name(&party(tlv(0x1c, b"\0\0x"))).is_none());
        assert!(edi_party_name(&party([tlv(0x0c, b"x"), tlv(0x05, b"")].concat())).is_none());
        // BER's constructed form, segments of any tag, to six layers.
        let split = tlv(0x3e, &[tlv(0x1e, b"x"), tlv(0x04, b"y")].concat());
        assert!(edi_party_name(&party(split)).is_some());
        assert!(edi_party_name(&party(tlv(0x3e, &tlv(0x1e, b"x")))).is_none());
        let mut nested = tlv(0x0c, b"x");
        for layers in 1..=7 {
            nested = tlv(0x2c, &nested);
            assert_eq!(
                edi_party_name(&party(nested.clone())).is_some(),
                layers <= 6,
                "{layers}"
            );
        }
    }

    fn raw(shape: Option<Shape>) -> String {
        match shape {
            Some(Shape::Raw(text)) => String::from_utf8_lossy(&text).into_owned(),
            _ => String::new(),
        }
    }

    #[test]
    fn distribution_points_and_constraints_print_names_as_lines() {
        let name = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[&[0x06, 0x03, 0x55, 0x04, 0x03][..], &tlv(0x0c, b"X")].concat(),
                ),
            ),
        );
        let upn = [
            0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03,
        ];
        let other = tlv(0xa0, &[&upn[..], &tlv(0xa0, &tlv(0x0c, b"u@x"))].concat());
        let point = [
            tlv(
                0xa0,
                &tlv(0xa0, &[tlv(0xa4, &name), tlv(0x86, b"u\tx")].concat()),
            ),
            tlv(0xa2, &other),
        ]
        .concat();
        assert_eq!(
            raw(distribution_points(&tlv(0x30, &tlv(0x30, &point)), 4)),
            "    Full Name:\n      DirName:CN = X\n      URI:u.x\n    CRL Issuer:\n      othername:UPN:u@x"
        );
        let trees = tlv(
            0xa0,
            &[tlv(0x30, &other), tlv(0x30, &tlv(0x81, b"a\0b"))].concat(),
        );
        assert_eq!(
            raw(name_constraints(&tlv(0x30, &trees), 4)),
            "    Permitted:\n      othername:UPN:u@x\n      email:a.b"
        );
        assert_eq!(raw(name_constraints(&tlv(0x30, &[]), 4)), "");
    }
}
