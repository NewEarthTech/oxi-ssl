//! `asn1parse`: the elements of BER data, one line each
//! (openssl-asn1parse(1)); see [`ber`] for how the lines read.
//!
//! The data is the first PEM block of the input, whatever its label (RFC
//! 1421 headers are skipped up to the blank line after them), its bytes
//! with `-inform DER`, or base64 read as `enc -a -d` reads it with `-inform
//! B64`. `-genstr` and `-genconf` make it instead, with OpenSSL's ASN.1
//! generator (ASN1_generate_nconf(3)), which x509v3 extensions share.
//! Each `-strparse` then moves to the bytes of the element at its offset:
//! a SEQUENCE's, a SET's, or a tagged element's whole encoding, or the
//! contents of any other type. `-offset` and `-length` cut what is left,
//! `-out` writes it, and the lines are printed unless `-noout`; `-item`
//! prints the fields of a type instead.
//!
//! `-oid` names identifiers as the oracle's file reader does: each line an
//! identifier in digits and dots, its last character dropped as the
//! newline, then the character after the digits and any white space, a
//! short name, white space, and a long name to the end of the line. The
//! first line that does not start with a letter or digit, holds no
//! identifier, or names an identifier, a short name, or a long name the
//! table has already ends the file.
//!
//! Not here yet: `-item` for any type but a certificate (`X509`), a CRL
//! (`X509_CRL`), and a CMS message (`CMS_ContentInfo`), the types oxi-ssl
//! reads whose fields it can print.

mod ber;

use std::collections::HashMap;

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::cms::{ContentInfo, ITEMS, print_item};
use oxi_ssl::x509::name::{object_by_name, object_name};
use oxi_ssl::x509::{Certificate, CertificateRevocationList};
use zeroize::Zeroizing;

use self::ber::{Dig, Dump, Names};
use super::enc::base64::Decoder;
use super::{strerror, usage_error};
use crate::Io;
use crate::config::{Config, ConfigError};
use crate::keys::file::{Access, Input, create_output, open_input, read_input};
use crate::opts::{self, Entry, FileFormat, ParseError, Spec, Token, Value};

const SPEC: Spec = Spec {
    command: "asn1parse",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("oid", Value::InFile, "file of extra oid definitions"),
        Entry::Section("I/O options"),
        Entry::opt("inform", Value::Parm, "input format - one of DER PEM B64"),
        Entry::opt("in", Value::InFile, "input file"),
        Entry::opt(
            "out",
            Value::OutFile,
            "output file (output format is always DER)",
        ),
        Entry::flag("noout", "do not produce any output"),
        Entry::opt("offset", Value::Positive, "offset into file"),
        Entry::opt("length", Value::Positive, "length of section in file"),
        Entry::opt(
            "strparse",
            Value::Positive,
            "offset; a series of these can be used to 'dig'",
        ),
        Entry::Note("into multiple ASN1 blob wrappings"),
        Entry::opt(
            "genstr",
            Value::Str,
            "string to generate ASN1 structure from",
        ),
        Entry::opt(
            "genconf",
            Value::Str,
            "file to generate ASN1 structure from",
        ),
        Entry::flag("strictpem", "equivalent to '-inform pem' (obsolete)"),
        Entry::opt("item", Value::Str, "item to parse and print"),
        Entry::Note("(-inform  will be ignored)"),
        Entry::Section("Formatting options"),
        Entry::flag("i", "indents the output"),
        Entry::flag("dump", "unknown data in hex form"),
        Entry::opt(
            "dlimit",
            Value::Positive,
            "dump the first arg bytes of unknown data in hex form",
        ),
    ],
};

/// The formats `-inform` takes, as the oracle's error lists them.
const FORMATS: &str = "pem der b64";

/// How the input is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inform {
    Pem,
    Der,
    Base64,
}

/// What the command line asked for.
struct Request<'a> {
    inform: Inform,
    input: Option<&'a [u8]>,
    output: Option<&'a [u8]>,
    oid: Option<&'a [u8]>,
    noout: bool,
    offset: usize,
    length: usize,
    strparse: Vec<(usize, &'a [u8])>,
    genstr: Option<&'a [u8]>,
    genconf: Option<&'a [u8]>,
    item: Option<&'a [u8]>,
    indent: bool,
    dump: Dump,
}

/// Runs `asn1parse`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let request = match parse(args) {
        Ok(request) => request,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    match execute(&request, io) {
        Ok(code) | Err(code) => code,
    }
}

fn parse(args: &[Vec<u8>]) -> Result<Request<'_>, ParseError> {
    let mut request = Request {
        inform: Inform::Pem,
        input: None,
        output: None,
        oid: None,
        noout: false,
        offset: 0,
        length: 0,
        strparse: Vec::new(),
        genstr: None,
        genconf: None,
        item: None,
        indent: false,
        dump: Dump::Off,
    };
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token? {
            Token::Opt(opt, value) => (opt.name, value),
            Token::Unlisted(name) => return Err(ParseError::Unknown(name.to_vec())),
        };
        let value = value.unwrap_or_default();
        let number = || {
            opts::integer(value)
                .ok()
                .and_then(|number| usize::try_from(number).ok())
                .unwrap_or(0)
        };
        match name {
            "inform" => request.inform = inform(value)?,
            "strictpem" => request.inform = Inform::Pem,
            "in" => request.input = Some(value),
            "out" => request.output = Some(value),
            "oid" => request.oid = Some(value),
            "noout" => request.noout = true,
            "offset" => request.offset = number(),
            "length" => request.length = number(),
            "strparse" => request.strparse.push((number(), value)),
            "genstr" => request.genstr = Some(value),
            "genconf" => request.genconf = Some(value),
            "item" => request.item = Some(value),
            "i" => request.indent = true,
            "dump" => request.dump = Dump::All,
            "dlimit" => request.dump = Dump::First(number()),
            _ => {}
        }
    }
    if let Some(first) = parser.params().first() {
        return Err(ParseError::Extra(first.to_vec()));
    }
    Ok(request)
}

/// The format `-inform` names, by the oracle's first-letter rules.
fn inform(value: &[u8]) -> Result<Inform, ParseError> {
    use crate::opts::BadFormat;
    let refuse = |first| ParseError::BadFormat {
        opt: "inform",
        value: value.to_vec(),
        first,
    };
    match FileFormat::parse(value) {
        Ok(FileFormat::Der) => Ok(Inform::Der),
        Ok(FileFormat::Pem) => Ok(Inform::Pem),
        Ok(FileFormat::Any) if matches!(value.first(), Some(b'b' | b'B')) => Ok(Inform::Base64),
        Ok(FileFormat::Any | FileFormat::Microsoft) | Err(BadFormat::Listed) => {
            Err(refuse(Some(Some(FORMATS))))
        }
        Err(BadFormat::Named) => Err(refuse(Some(None))),
        Err(BadFormat::Silent) => Err(refuse(None)),
    }
}

/// Everything after the command line. `Err` carries the exit code of a
/// command that stopped early, after saying why.
fn execute(request: &Request<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let mut names = OidTable::default();
    if let Some(file) = request.oid {
        let text = std::fs::read(opts::path(file)).map_err(|error| {
            say!(
                io.stderr,
                "Can't open \"",
                file,
                "\" for reading, ",
                strerror(&error)
            );
            1u8
        })?;
        names.load(&text);
    }
    let input = match request.input {
        Some(path) => Some(open_input(Some(path), io).map_err(|_| 1u8)?),
        None => None,
    };
    let mut output = match request.output {
        Some(path) => Some(create_output(Some(path), Access::Public, None, io).map_err(|_| 1u8)?),
        None => None,
    };
    let data = if request.genstr.is_some() || request.genconf.is_some() {
        generate(request, io)?
    } else {
        read(request.inform, input, io)?
    };
    let mut data: Zeroizing<Vec<u8>> = data;
    for &(offset, text) in &request.strparse {
        if offset >= data.len() {
            say!(io.stderr, "'", text, "' is out of range");
            continue;
        }
        match ber::dig(data.get(offset..).unwrap_or_default()) {
            Dig::Bytes(bytes) => data = Zeroizing::new(bytes),
            Dig::Opaque(name) => {
                say!(io.stderr, "Can't parse ", name, " type");
                return Err(1);
            }
            Dig::Broken => {
                say!(io.stderr, "Error parsing structure");
                return Err(1);
            }
        }
    }
    if request.offset >= data.len() {
        say!(io.stderr, "Error: offset out of range");
        return Err(1);
    }
    let left = data.len() - request.offset;
    let length = if request.length == 0 || request.length > left {
        left
    } else {
        request.length
    };
    let section = data
        .get(request.offset..request.offset + length)
        .unwrap_or_default();
    if let Some(output) = &mut output
        && let Err(error) = output.write_all(section, io.stdout)
    {
        return Err(output.failed(SPEC.command, &error, io.stderr));
    }
    if request.noout {
        return Ok(0);
    }
    if let Some(item) = request.item {
        return item_text(item, section, io);
    }
    let mut lines = Vec::new();
    let ok = ber::print(section, request.indent, request.dump, &names, &mut lines);
    let _ = io.stdout.write_all(&lines);
    Ok(if ok { 0 } else { 1 })
}

/// The data `-genstr` and `-genconf` describe.
fn generate(request: &Request<'_>, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, u8> {
    let config = match request.genconf {
        Some(file) => match Config::load(&opts::path(file)) {
            Ok(config) => config,
            Err(ConfigError::Open(error)) => {
                say!(
                    io.stderr,
                    "Can't open \"",
                    file,
                    "\" for reading, ",
                    strerror(&error)
                );
                return Err(1);
            }
            Err(ConfigError::Syntax { line, .. }) => {
                say!(
                    io.stderr,
                    "asn1parse: Error on line ",
                    line.to_string(),
                    " of config file \"",
                    file,
                    "\""
                );
                return Err(1);
            }
        },
        None => Config::default(),
    };
    let text = match (request.genstr, request.genconf) {
        (Some(text), _) => text.to_vec(),
        (None, file) => match config
            .sections()
            .first()
            .and_then(|section| section.get(b"asn1"))
        {
            Some(text) => text.to_vec(),
            None => {
                say!(
                    io.stderr,
                    "Can't find 'asn1' in '",
                    file.unwrap_or_default(),
                    "'"
                );
                return Err(1);
            }
        },
    };
    crate::x509v3::generate_value(&config, &text)
        .map(Zeroizing::new)
        .ok_or(1)
}

/// The input's bytes in `inform`.
fn read(inform: Inform, input: Option<Input>, io: &mut Io<'_>) -> Result<Zeroizing<Vec<u8>>, u8> {
    let raw = match input {
        Some(Input::File(file)) => {
            let size = file.metadata().map_or(0, |metadata| metadata.len());
            read_input(file, size)
        }
        Some(Input::Stdin { .. }) | None => read_input(&mut io.stdin, 0),
    }
    .unwrap_or_default();
    match inform {
        Inform::Der => Ok(raw),
        Inform::Base64 => {
            let mut out = Zeroizing::new(Vec::new());
            let mut decoder = Decoder::new(false);
            decoder.update(&raw, &mut out);
            decoder.finish(&mut out);
            Ok(out)
        }
        Inform::Pem => {
            let block = oxi_ssl::pem::decode(&raw).or_else(|error| match error {
                oxi_ssl::pem::Error::Headers => oxi_ssl::pem::decode(&without_headers(&raw)),
                other => Err(other),
            });
            match block {
                Ok(block) => Ok(Zeroizing::new(block.contents().to_vec())),
                Err(_) => {
                    say!(io.stderr, "Error reading PEM file");
                    Err(1)
                }
            }
        }
    }
}

/// `text` with the RFC 1421 headers of its first block dropped through
/// the blank line after them, as the oracle reads past them.
fn without_headers(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut lines = text.split_inclusive(|&byte| byte == b'\n');
    for line in lines.by_ref() {
        out.extend_from_slice(line);
        if line.starts_with(b"-----BEGIN ") {
            break;
        }
    }
    let body: Vec<&[u8]> = lines.collect();
    let blank = body.iter().position(|line| line.trim_ascii().is_empty());
    let start = blank.map_or(0, |blank| blank + 1);
    for line in body.get(start..).unwrap_or_default() {
        out.extend_from_slice(line);
    }
    out
}

/// What `-item NAME` prints for `der`: the fields of one value of the
/// type, which must decode as one, as the CMS crate's walk prints them.
fn item_text(name: &[u8], der: &[u8], io: &mut Io<'_>) -> Result<u8, u8> {
    let Some(name) = std::str::from_utf8(name)
        .ok()
        .filter(|name| ITEMS.contains(name))
    else {
        say!(io.stderr, "Unknown item name ", name);
        say!(io.stderr, "Supported types:");
        for item in ITEMS {
            say!(io.stderr, "    ", item);
        }
        return Err(1);
    };
    let element = ber::element(der);
    let decodes = element.is_some_and(|element| match name {
        "X509" => Certificate::from_der(element).is_ok(),
        "X509_CRL" => CertificateRevocationList::from_der(element).is_ok(),
        _ => ContentInfo::from_ber(element).is_ok(),
    });
    let text = element
        .filter(|_| decodes)
        .and_then(|element| print_item(name, element));
    let Some(text) = text else {
        say!(io.stderr, "Error parsing item ", name);
        return Err(1);
    };
    let _ = io.stdout.write_all(&text);
    Ok(0)
}

/// The short and long name `-oid` gives an object, either left out.
type AddedNames = (Option<Vec<u8>>, Option<Vec<u8>>);

/// The objects `-oid` adds, by contents octets.
#[derive(Default)]
struct OidTable {
    added: HashMap<Vec<u8>, AddedNames>,
}

/// The longest line the oracle's `-oid` reader takes at a time, its
/// newline included.
const OID_LINE: usize = 511;

impl OidTable {
    /// Adds the objects of an `-oid` file; see the module's notes.
    fn load(&mut self, text: &[u8]) {
        let mut rest = text;
        while !rest.is_empty() {
            let take = rest
                .iter()
                .take(OID_LINE)
                .position(|&byte| byte == b'\n')
                .map_or(rest.len().min(OID_LINE), |newline| newline + 1);
            let (line, tail) = rest.split_at(take);
            rest = tail;
            let line = line.get(..line.len() - 1).unwrap_or_default();
            if !self.add_line(line) {
                return;
            }
        }
    }

    /// Adds one line's object; false ends the file.
    fn add_line(&mut self, line: &[u8]) -> bool {
        if !line.first().is_some_and(u8::is_ascii_alphanumeric) {
            return false;
        }
        let digits = line
            .iter()
            .position(|&byte| !(byte.is_ascii_digit() || byte == b'.'))
            .unwrap_or(line.len());
        let (oid, rest) = line.split_at(digits);
        if oid.is_empty() {
            return false;
        }
        let words = rest.get(1..).unwrap_or_default();
        let words = trim_start(words);
        let (short, long) = if words.is_empty() {
            (None, None)
        } else {
            let end = words
                .iter()
                .position(|&byte| is_space(byte))
                .unwrap_or(words.len());
            let (short, after) = words.split_at(end);
            let long = trim_start(after.get(1..).unwrap_or_default());
            (
                Some(short.to_vec()),
                (!long.is_empty()).then(|| long.to_vec()),
            )
        };
        let Some(contents) = parse_dotted(oid) else {
            return false;
        };
        let taken = |name: &[u8], long: bool| {
            let builtin = std::str::from_utf8(name)
                .ok()
                .and_then(object_by_name)
                .and_then(|oid| object_name(&oid))
                .is_some_and(|(s, l)| (if long { l } else { s }).as_bytes() == name);
            builtin
                || self
                    .added
                    .values()
                    .any(|(s, l)| (if long { l } else { s }).as_deref() == Some(name))
        };
        let exists = ber::identifier(&contents).is_some_and(|oid| object_name(&oid).is_some())
            || self.added.contains_key(&contents);
        if exists
            || short.as_deref().is_some_and(|name| taken(name, false))
            || long.as_deref().is_some_and(|name| taken(name, true))
        {
            return false;
        }
        self.added.insert(contents, (short, long));
        true
    }
}

impl Names for OidTable {
    fn name(&self, contents: &[u8]) -> Option<String> {
        if let Some((short, long)) = self.added.get(contents) {
            return long
                .as_ref()
                .or(short.as_ref())
                .map(|name| String::from_utf8_lossy(name).into_owned());
        }
        let oid: ObjectIdentifier = ber::identifier(contents)?;
        object_name(&oid).map(|(_, long)| long.to_string())
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

fn trim_start(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| !is_space(byte))
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// Dotted text as OpenSSL reads an identifier: a first arc of 0, 1, or 2
/// and a dot, then arcs of digits, leading zeros allowed, the second below
/// 40 under 0 and 1, and at most one dot at the end. The contents octets.
fn parse_dotted(text: &[u8]) -> Option<Vec<u8>> {
    let text = text.strip_suffix(b".").unwrap_or(text);
    let mut arcs = text.split(|&byte| byte == b'.');
    let first = match arcs.next()? {
        b"0" => 0u128,
        b"1" => 1,
        b"2" => 2,
        _ => return None,
    };
    let mut values = Vec::new();
    for arc in arcs {
        if arc.is_empty() || !arc.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let value = arc.iter().try_fold(0u128, |value, &digit| {
            value.checked_mul(10)?.checked_add(u128::from(digit - b'0'))
        })?;
        values.push(value);
    }
    let (&second, rest) = values.split_first()?;
    if first < 2 && second >= 40 {
        return None;
    }
    let mut out = Vec::new();
    for value in std::iter::once(first * 40 + second).chain(rest.iter().copied()) {
        let mut groups = vec![(value & 0x7f) as u8];
        let mut value = value >> 7;
        while value > 0 {
            groups.push((value & 0x7f) as u8 | 0x80);
            value >>= 7;
        }
        out.extend(groups.iter().rev());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{OidTable, parse_dotted};
    use crate::commands::asn1parse::ber::Names;

    #[test]
    fn dotted_text_is_read_as_openssl_reads_it() {
        assert_eq!(parse_dotted(b"1.2.3.4"), Some(vec![0x2a, 3, 4]));
        assert_eq!(parse_dotted(b"1.2.3.4."), Some(vec![0x2a, 3, 4]));
        assert_eq!(parse_dotted(b"1.2.03.4"), Some(vec![0x2a, 3, 4]));
        for bad in ["1.2.3.4..", "1..2", "01.2", "3.1", "1.40", "1", ""] {
            assert_eq!(parse_dotted(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn oid_files_stop_at_the_first_bad_line() {
        let mut table = OidTable::default();
        table.load(b"1.2.3.4 sn ln with\ttab\n1.2.3 sn other\n1.2.5 a b\n");
        assert_eq!(table.name(&[0x2a, 3, 4]), Some("ln with\ttab".into()));
        assert_eq!(table.name(&[0x2a, 3]), None);
        assert_eq!(table.name(&[0x2a, 5]), None);
        let mut table = OidTable::default();
        table.load(b"1.2.3.4x sn ln");
        assert_eq!(table.name(&[0x2a, 3, 4]), Some("l".into()));
        let mut table = OidTable::default();
        table.load(b"1.2.3.4 sn countryName\n");
        assert_eq!(table.name(&[0x2a, 3, 4]), None);
    }
}
