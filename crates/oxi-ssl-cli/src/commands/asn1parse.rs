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
//! table has already ends the file. The names it adds name objects in
//! `-genstr` and `-genconf` too, as the oracle's generator reads them.
//!
//! Not here yet: `-item` for any type but a certificate (`X509`), a CRL
//! (`X509_CRL`), and a CMS message (`CMS_ContentInfo`), the types oxi-ssl
//! reads whose fields it can print.

mod ber;

use std::collections::{HashMap, HashSet};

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

pub(super) const SPEC: Spec = Spec {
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

/// The lines `asn1parse -i -dump` prints for `data`, which `pkeyutl
/// -asn1parse` prints for its output and `-certopt ext_parse` for an
/// extension with no printer, ending in `Error in encoding` where the BER
/// stops parsing; and whether it parsed to the end.
pub(crate) fn indented_dump(data: &[u8], out: &mut Vec<u8>) -> bool {
    ber::print(data, true, Dump::All, &OidTable::default(), out)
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
        Ok(FileFormat::Any | FileFormat::Msblob | FileFormat::Pvk) | Err(BadFormat::Listed) => {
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
        let text = std::fs::File::open(opts::path(file))
            .and_then(|file| {
                let size = file.metadata().map_or(0, |metadata| metadata.len());
                read_input(file, size)
            })
            .map_err(|error| {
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
        generate(request, &names, io)?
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

/// The lines `asn1parse -inform DER -i -oid FILE` prints for `data`, where
/// `oids` is the file's text: the `-oid` reader and the names it adds, for
/// the fuzz target.
pub fn print_with_oids(oids: &[u8], data: &[u8]) -> Vec<u8> {
    let mut names = OidTable::default();
    names.load(oids);
    let mut lines = Vec::new();
    ber::print(data, true, Dump::Off, &names, &mut lines);
    lines
}

/// The data `-genstr` and `-genconf` describe.
fn generate(
    request: &Request<'_>,
    names: &OidTable,
    io: &mut Io<'_>,
) -> Result<Zeroizing<Vec<u8>>, u8> {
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
    crate::x509v3::generate_value(&config, &|name| names.object(name), &text)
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

/// The objects `-oid` adds, by contents octets, and the short and long
/// names they add, each looked up at once.
#[derive(Default)]
struct OidTable {
    added: HashMap<Vec<u8>, AddedNames>,
    short_names: HashSet<Vec<u8>>,
    long_names: HashSet<Vec<u8>>,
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
            let added = if long {
                &self.long_names
            } else {
                &self.short_names
            };
            builtin || added.contains(name)
        };
        let exists = ber::identifier(&contents).is_some_and(|oid| object_name(&oid).is_some())
            || self.added.contains_key(&contents);
        if exists
            || short.as_deref().is_some_and(|name| taken(name, false))
            || long.as_deref().is_some_and(|name| taken(name, true))
        {
            return false;
        }
        self.short_names.extend(short.clone());
        self.long_names.extend(long.clone());
        self.added.insert(contents, (short, long));
        true
    }

    /// The object `text` names for the generator, looked up as the oracle
    /// looks a name up: by short name, then by long name, each as written
    /// and in the built-in table and the file's alike, then as a number.
    /// The file adds no name the table has at the same level, so a short
    /// name it adds comes before a long name the table has, and a short
    /// name the table has before a long name it adds.
    fn object(&self, text: &[u8]) -> Option<ObjectIdentifier> {
        let added = |long: bool| {
            self.added
                .iter()
                .find(|(_, (short, long_name))| {
                    if long { long_name } else { short }.as_deref() == Some(text)
                })
                .map(|(contents, _)| contents)
        };
        if let Some(contents) = added(false) {
            return ber::identifier(contents);
        }
        if let Some(oid) = std::str::from_utf8(text).ok().and_then(object_by_name) {
            return Some(oid);
        }
        match added(true) {
            Some(contents) => ber::identifier(contents),
            None => crate::x509v3::object(text),
        }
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

/// The contents octets of an `-oid` line's identifier, its digits and
/// dots read as the oracle reads any number it takes for an object
/// ([`x509v3::dotted`](crate::x509v3::dotted)): one dot at the end is
/// dropped, an empty arc is 0, and arcs after the first may have leading
/// zeros. An arc may be any size, and the identifier as long as the line.
fn parse_dotted(text: &[u8]) -> Option<Vec<u8>> {
    let text = crate::x509v3::dotted(std::str::from_utf8(text).ok()?)?;
    let mut out = vec![0; text.len()];
    let len = ObjectIdentifier::encode_dotted(&text, &mut out).ok()?;
    out.truncate(len);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{OidTable, parse_dotted};
    use crate::commands::asn1parse::ber::{self, Dump, Names};

    /// What the 4.1.1 oracle printed for each input, given as DER with
    /// these options: `asn1parse -inform DER -in FILE OPTIONS`, its exit
    /// code, and its stdout.
    #[rustfmt::skip]
    const GOLDEN: &[(&str, &[&str], u8, &str)] = &[
        ("0101ff", &[], 0, "    0:d=0  hl=2 l=   1 prim: BOOLEAN           :255\n"),
        ("01020000", &[], 0, "    0:d=0  hl=2 l=   2 prim: BOOLEAN           :BAD BOOLEAN:0:[0000]\n"),
        ("0100", &["-dump"], 0, "    0:d=0  hl=2 l=   0 prim: BOOLEAN           :BAD BOOLEAN:[]\n"),
        ("0202ff7f", &[], 0, "    0:d=0  hl=2 l=   2 prim: INTEGER           :-81\n"),
        ("02020080", &[], 0, "    0:d=0  hl=2 l=   2 prim: INTEGER           :80\n"),
        ("020100", &[], 0, "    0:d=0  hl=2 l=   1 prim: INTEGER           :00\n"),
        ("0200", &[], 0, "    0:d=0  hl=2 l=   0 prim: INTEGER           :BAD INTEGER:[]\n"),
        ("020400010203", &[], 0, "    0:d=0  hl=2 l=   4 prim: INTEGER           :BAD INTEGER:[00010203]\n"),
        ("0a02ff80", &[], 0, "    0:d=0  hl=2 l=   2 prim: ENUMERATED        :BAD ENUMERATED:[FF80]\n"),
        ("0a0105", &[], 0, "    0:d=0  hl=2 l=   1 prim: ENUMERATED        :05\n"),
        ("0500", &["-dump"], 0, "    0:d=0  hl=2 l=   0 prim: NULL              \n"),
        ("050101", &["-dump"], 0, "    0:d=0  hl=2 l=   1 prim: NULL              \n      0000 - 01                                                .\n"),
        ("06032a0304", &[], 0, "    0:d=0  hl=2 l=   3 prim: OBJECT            :1.2.3.4\n"),
        ("0603550403", &[], 0, "    0:d=0  hl=2 l=   3 prim: OBJECT            :commonName\n"),
        ("0603808001", &[], 0, "    0:d=0  hl=2 l=   3 prim: OBJECT            :BAD OBJECT:[808001]\n"),
        ("06022a80", &[], 0, "    0:d=0  hl=2 l=   2 prim: OBJECT            :BAD OBJECT:[2A80]\n"),
        ("0c03414243", &["-dump"], 0, "    0:d=0  hl=2 l=   3 prim: UTF8STRING        :ABC\n"),
        ("1603612062", &[], 0, "    0:d=0  hl=2 l=   3 prim: IA5STRING         :a b\n"),
        ("170450515253", &[], 0, "    0:d=0  hl=2 l=   4 prim: UTCTIME           :PQRS\n"),
        ("1e0400410042", &["-dump"], 0, "    0:d=0  hl=2 l=   4 prim: BMPSTRING         \n"),
        ("1c0400410042", &["-dump"], 0, "    0:d=0  hl=2 l=   4 prim: UNIVERSALSTRING   \n      0000 - 00 41 00 42                                       .A.B\n"),
        ("04020a0d", &[], 0, "    0:d=0  hl=2 l=   2 prim: OCTET STRING      :\n\r\n"),
        ("0402a1a2", &[], 0, "    0:d=0  hl=2 l=   2 prim: OCTET STRING      [HEX DUMP]:A1A2\n"),
        ("0402a1a2", &["-dump"], 0, "    0:d=0  hl=2 l=   2 prim: OCTET STRING      \n      0000 - a1 a2                                             ..\n"),
        ("0402a1a2", &["-dlimit", "1"], 0, "    0:d=0  hl=2 l=   2 prim: OCTET STRING      \n      0000 - a1                                                .\n"),
        ("0400", &["-dump"], 0, "    0:d=0  hl=2 l=   0 prim: OCTET STRING      \n"),
        ("04017f", &[], 0, "    0:d=0  hl=2 l=   1 prim: OCTET STRING      [HEX DUMP]:7F\n"),
        ("040120", &[], 0, "    0:d=0  hl=2 l=   1 prim: OCTET STRING      : \n"),
        ("03020780", &["-dump"], 0, "    0:d=0  hl=2 l=   2 prim: BIT STRING        \n      0000 - 07 80                                             ..\n"),
        ("0300", &["-dump"], 0, "    0:d=0  hl=2 l=   0 prim: BIT STRING        \n"),
        ("09024142", &["-dump"], 0, "    0:d=0  hl=2 l=   2 prim: REAL              \n      0000 - 41 42                                             AB\n"),
        ("10024142", &["-dump"], 0, "    0:d=0  hl=2 l=   2 prim: SEQUENCE          \n      0000 - 41 42                                             AB\n"),
        ("00024142020101", &["-dump"], 0, "    0:d=0  hl=2 l=   2 prim: EOC               \n      0000 - 41 42                                             AB\n"),
        ("8103414243", &["-dump"], 0, "    0:d=0  hl=2 l=   3 prim: cont [ 1 ]        \n"),
        ("1f2203414243", &["-dump"], 0, "    0:d=0  hl=3 l=   3 prim: <ASN1 34>         \n      0000 - 41 42 43                                          ABC\n"),
        ("bf220302010a", &["-i"], 0, "    0:d=0  hl=3 l=   3 cons: cont [ 34 ]       \n    3:d=1  hl=2 l=   1 prim:  INTEGER           :0A\n"),
        ("5f8101024142", &[], 0, "    0:d=0  hl=4 l=   2 prim: appl [ 129 ]      \n"),
        ("df1f0141", &[], 0, "    0:d=0  hl=3 l=   1 prim: priv [ 31 ]       \n"),
        ("ff8ff0808000", &[], 1, "Error in encoding\n"),
        ("1f8080010100", &[], 0, "    0:d=0  hl=5 l=   1 prim: BOOLEAN           :0\n"),
        ("3006020101020102", &["-i"], 0, "    0:d=0  hl=2 l=   6 cons: SEQUENCE          \n    2:d=1  hl=2 l=   1 prim:  INTEGER           :01\n    5:d=1  hl=2 l=   1 prim:  INTEGER           :02\n"),
        ("30800201010000", &["-i"], 0, "    0:d=0  hl=2 l=inf  cons: SEQUENCE          \n    2:d=1  hl=2 l=   1 prim:  INTEGER           :01\n    5:d=1  hl=2 l=   0 prim:  EOC               \n"),
        ("3080020101", &[], 0, "    0:d=0  hl=2 l=inf  cons: SEQUENCE          \n    2:d=1  hl=2 l=   1 prim: INTEGER           :01\n"),
        ("30803080020101000000", &["-i"], 1, "    0:d=0  hl=2 l=inf  cons: SEQUENCE          \n    2:d=1  hl=2 l=inf  cons:  SEQUENCE          \n    4:d=2  hl=2 l=   1 prim:   INTEGER           :01\n    7:d=2  hl=2 l=   0 prim:   EOC               \nError in encoding\n"),
        ("30050201010201", &[], 1, "    0:d=0  hl=2 l=   5 cons: SEQUENCE          \n    2:d=1  hl=2 l=   1 prim: INTEGER           :01\nError in encoding\n"),
        ("3005020101", &[], 1, "Error in encoding\n"),
        ("300400000201", &[], 1, "    0:d=0  hl=2 l=   4 cons: SEQUENCE          \n    2:d=1  hl=2 l=   0 prim: EOC               \nError in encoding\n"),
        ("0000020101", &[], 0, "    0:d=0  hl=2 l=   0 prim: EOC               \n"),
        ("3080000002010100", &[], 1, "    0:d=0  hl=2 l=inf  cons: SEQUENCE          \n    2:d=1  hl=2 l=   0 prim: EOC               \n    4:d=0  hl=2 l=   1 prim: INTEGER           :01\nError in encoding\n"),
        ("24800401610401620000", &["-i"], 0, "    0:d=0  hl=2 l=inf  cons: OCTET STRING      \n    2:d=1  hl=2 l=   1 prim:  OCTET STRING      :a\n    5:d=1  hl=2 l=   1 prim:  OCTET STRING      :b\n    8:d=1  hl=2 l=   0 prim:  EOC               \n"),
        ("04800000", &[], 1, "Error in encoding\n"),
        ("048100", &[], 0, "    0:d=0  hl=3 l=   0 prim: OCTET STRING      \n"),
        ("04890000000000000000000100", &[], 0, "    0:d=0  hl=11 l=   0 prim: OCTET STRING      \n   11:d=0  hl=2 l=   0 prim: BOOLEAN           :BAD BOOLEAN:[]\n"),
        ("0488800000000000000000", &[], 1, "Error in encoding\n"),
        ("1fffffffffff7f00", &[], 1, "Error in encoding\n"),
        ("30", &[], 1, "Error in encoding\n"),
        ("2c0441424344", &[], 1, "    0:d=0  hl=2 l=   4 cons: UTF8STRING        \nError in encoding\n"),
        ("0428a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", &["-dump"], 0, "    0:d=0  hl=2 l=  40 prim: OCTET STRING      \n      0000 - a1 a1 a1 a1 a1 a1 a1 a1-a1 a1 a1 a1 a1 a1 a1 a1   ................\n      0010 - a1 a1 a1 a1 a1 a1 a1 a1-a1 a1 a1 a1 a1 a1 a1 a1   ................\n      0020 - a1 a1 a1 a1 a1 a1 a1 a1-                          ........\n"),
        ("0428a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", &["-dlimit", "20"], 0, "    0:d=0  hl=2 l=  40 prim: OCTET STRING      \n      0000 - a1 a1 a1 a1 a1 a1 a1 a1-a1 a1 a1 a1 a1 a1 a1 a1   ................\n      0010 - a1 a1 a1 a1                                       ....\n"),
        ("30250423a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", &["-i", "-dump"], 0, "    0:d=0  hl=2 l=  37 cons: SEQUENCE          \n    2:d=1  hl=2 l=  35 prim:  OCTET STRING      \n      0000 - a1 a1 a1 a1 a1 a1 a1 a1-a1 a1 a1 a1 a1 a1 a1 a1   ................\n      0010 - a1 a1 a1 a1 a1 a1 a1 a1-a1 a1 a1 a1 a1 a1 a1 a1   ................\n      0020 - a1 a1 a1                                          ...\n"),
        ("06142a81808080808080808080808080808080808000", &[], 0, "    0:d=0  hl=2 l=  20 prim: OBJECT            :1.2.85070591730234615865843651857942052864\n"),
        ("07024142", &["-dump"], 0, "    0:d=0  hl=2 l=   2 prim: OBJECT DESCRIPTOR \n      0000 - 41 42                                             AB\n"),
        ("1a024142", &[], 0, "    0:d=0  hl=2 l=   2 prim: VISIBLESTRING     :AB\n"),
        ("060155", &[], 0, "    0:d=0  hl=2 l=   1 prim: OBJECT            :directory services (X.500)\n"),
        ("0603280101", &[], 0, "    0:d=0  hl=2 l=   3 prim: OBJECT            :1.0.1.1\n"),
        ("06025001", &[], 0, "    0:d=0  hl=2 l=   2 prim: OBJECT            :2.0.1\n"),
        ("df84ccd8855200", &[], 0, "    0:d=0  hl=7 l=   0 prim: priv [ 1234567890 ] \n"),
        ("9f84ccd8855200", &[], 0, "    0:d=0  hl=7 l=   0 prim: cont [ 1234567890 ]\n"),
        ("5f84ccd8855200", &[], 0, "    0:d=0  hl=7 l=   0 prim: appl [ 1234567890 ]\n"),
        ("9f87ffffff7f00", &[], 0, "    0:d=0  hl=7 l=   0 prim: cont [ 2147483647 ]\n"),
        ("9f88808080800000", &[], 1, "Error in encoding\n"),
        ("308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080308030803080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", &[], 1, "    0:d=0  hl=2 l=inf  cons: SEQUENCE          \n    2:d=1  hl=2 l=inf  cons: SEQUENCE          \n    4:d=2  hl=2 l=inf  cons: SEQUENCE          \n    6:d=3  hl=2 l=inf  cons: SEQUENCE          \n    8:d=4  hl=2 l=inf  cons: SEQUENCE          \n   10:d=5  hl=2 l=inf  cons: SEQUENCE          \n   12:d=6  hl=2 l=inf  cons: SEQUENCE          \n   14:d=7  hl=2 l=inf  cons: SEQUENCE          \n   16:d=8  hl=2 l=inf  cons: SEQUENCE          \n   18:d=9  hl=2 l=inf  cons: SEQUENCE          \n   20:d=10 hl=2 l=inf  cons: SEQUENCE          \n   22:d=11 hl=2 l=inf  cons: SEQUENCE          \n   24:d=12 hl=2 l=inf  cons: SEQUENCE          \n   26:d=13 hl=2 l=inf  cons: SEQUENCE          \n   28:d=14 hl=2 l=inf  cons: SEQUENCE          \n   30:d=15 hl=2 l=inf  cons: SEQUENCE          \n   32:d=16 hl=2 l=inf  cons: SEQUENCE          \n   34:d=17 hl=2 l=inf  cons: SEQUENCE          \n   36:d=18 hl=2 l=inf  cons: SEQUENCE          \n   38:d=19 hl=2 l=inf  cons: SEQUENCE          \n   40:d=20 hl=2 l=inf  cons: SEQUENCE          \n   42:d=21 hl=2 l=inf  cons: SEQUENCE          \n   44:d=22 hl=2 l=inf  cons: SEQUENCE          \n   46:d=23 hl=2 l=inf  cons: SEQUENCE          \n   48:d=24 hl=2 l=inf  cons: SEQUENCE          \n   50:d=25 hl=2 l=inf  cons: SEQUENCE          \n   52:d=26 hl=2 l=inf  cons: SEQUENCE          \n   54:d=27 hl=2 l=inf  cons: SEQUENCE          \n   56:d=28 hl=2 l=inf  cons: SEQUENCE          \n   58:d=29 hl=2 l=inf  cons: SEQUENCE          \n   60:d=30 hl=2 l=inf  cons: SEQUENCE          \n   62:d=31 hl=2 l=inf  cons: SEQUENCE          \n   64:d=32 hl=2 l=inf  cons: SEQUENCE          \n   66:d=33 hl=2 l=inf  cons: SEQUENCE          \n   68:d=34 hl=2 l=inf  cons: SEQUENCE          \n   70:d=35 hl=2 l=inf  cons: SEQUENCE          \n   72:d=36 hl=2 l=inf  cons: SEQUENCE          \n   74:d=37 hl=2 l=inf  cons: SEQUENCE          \n   76:d=38 hl=2 l=inf  cons: SEQUENCE          \n   78:d=39 hl=2 l=inf  cons: SEQUENCE          \n   80:d=40 hl=2 l=inf  cons: SEQUENCE          \n   82:d=41 hl=2 l=inf  cons: SEQUENCE          \n   84:d=42 hl=2 l=inf  cons: SEQUENCE          \n   86:d=43 hl=2 l=inf  cons: SEQUENCE          \n   88:d=44 hl=2 l=inf  cons: SEQUENCE          \n   90:d=45 hl=2 l=inf  cons: SEQUENCE          \n   92:d=46 hl=2 l=inf  cons: SEQUENCE          \n   94:d=47 hl=2 l=inf  cons: SEQUENCE          \n   96:d=48 hl=2 l=inf  cons: SEQUENCE          \n   98:d=49 hl=2 l=inf  cons: SEQUENCE          \n  100:d=50 hl=2 l=inf  cons: SEQUENCE          \n  102:d=51 hl=2 l=inf  cons: SEQUENCE          \n  104:d=52 hl=2 l=inf  cons: SEQUENCE          \n  106:d=53 hl=2 l=inf  cons: SEQUENCE          \n  108:d=54 hl=2 l=inf  cons: SEQUENCE          \n  110:d=55 hl=2 l=inf  cons: SEQUENCE          \n  112:d=56 hl=2 l=inf  cons: SEQUENCE          \n  114:d=57 hl=2 l=inf  cons: SEQUENCE          \n  116:d=58 hl=2 l=inf  cons: SEQUENCE          \n  118:d=59 hl=2 l=inf  cons: SEQUENCE          \n  120:d=60 hl=2 l=inf  cons: SEQUENCE          \n  122:d=61 hl=2 l=inf  cons: SEQUENCE          \n  124:d=62 hl=2 l=inf  cons: SEQUENCE          \n  126:d=63 hl=2 l=inf  cons: SEQUENCE          \n  128:d=64 hl=2 l=inf  cons: SEQUENCE          \n  130:d=65 hl=2 l=inf  cons: SEQUENCE          \n  132:d=66 hl=2 l=inf  cons: SEQUENCE          \n  134:d=67 hl=2 l=inf  cons: SEQUENCE          \n  136:d=68 hl=2 l=inf  cons: SEQUENCE          \n  138:d=69 hl=2 l=inf  cons: SEQUENCE          \n  140:d=70 hl=2 l=inf  cons: SEQUENCE          \n  142:d=71 hl=2 l=inf  cons: SEQUENCE          \n  144:d=72 hl=2 l=inf  cons: SEQUENCE          \n  146:d=73 hl=2 l=inf  cons: SEQUENCE          \n  148:d=74 hl=2 l=inf  cons: SEQUENCE          \n  150:d=75 hl=2 l=inf  cons: SEQUENCE          \n  152:d=76 hl=2 l=inf  cons: SEQUENCE          \n  154:d=77 hl=2 l=inf  cons: SEQUENCE          \n  156:d=78 hl=2 l=inf  cons: SEQUENCE          \n  158:d=79 hl=2 l=inf  cons: SEQUENCE          \n  160:d=80 hl=2 l=inf  cons: SEQUENCE          \n  162:d=81 hl=2 l=inf  cons: SEQUENCE          \n  164:d=82 hl=2 l=inf  cons: SEQUENCE          \n  166:d=83 hl=2 l=inf  cons: SEQUENCE          \n  168:d=84 hl=2 l=inf  cons: SEQUENCE          \n  170:d=85 hl=2 l=inf  cons: SEQUENCE          \n  172:d=86 hl=2 l=inf  cons: SEQUENCE          \n  174:d=87 hl=2 l=inf  cons: SEQUENCE          \n  176:d=88 hl=2 l=inf  cons: SEQUENCE          \n  178:d=89 hl=2 l=inf  cons: SEQUENCE          \n  180:d=90 hl=2 l=inf  cons: SEQUENCE          \n  182:d=91 hl=2 l=inf  cons: SEQUENCE          \n  184:d=92 hl=2 l=inf  cons: SEQUENCE          \n  186:d=93 hl=2 l=inf  cons: SEQUENCE          \n  188:d=94 hl=2 l=inf  cons: SEQUENCE          \n  190:d=95 hl=2 l=inf  cons: SEQUENCE          \n  192:d=96 hl=2 l=inf  cons: SEQUENCE          \n  194:d=97 hl=2 l=inf  cons: SEQUENCE          \n  196:d=98 hl=2 l=inf  cons: SEQUENCE          \n  198:d=99 hl=2 l=inf  cons: SEQUENCE          \n  200:d=100 hl=2 l=inf  cons: SEQUENCE          \n  202:d=101 hl=2 l=inf  cons: SEQUENCE          \n  204:d=102 hl=2 l=inf  cons: SEQUENCE          \n  206:d=103 hl=2 l=inf  cons: SEQUENCE          \n  208:d=104 hl=2 l=inf  cons: SEQUENCE          \n  210:d=105 hl=2 l=inf  cons: SEQUENCE          \n  212:d=106 hl=2 l=inf  cons: SEQUENCE          \n  214:d=107 hl=2 l=inf  cons: SEQUENCE          \n  216:d=108 hl=2 l=inf  cons: SEQUENCE          \n  218:d=109 hl=2 l=inf  cons: SEQUENCE          \n  220:d=110 hl=2 l=inf  cons: SEQUENCE          \n  222:d=111 hl=2 l=inf  cons: SEQUENCE          \n  224:d=112 hl=2 l=inf  cons: SEQUENCE          \n  226:d=113 hl=2 l=inf  cons: SEQUENCE          \n  228:d=114 hl=2 l=inf  cons: SEQUENCE          \n  230:d=115 hl=2 l=inf  cons: SEQUENCE          \n  232:d=116 hl=2 l=inf  cons: SEQUENCE          \n  234:d=117 hl=2 l=inf  cons: SEQUENCE          \n  236:d=118 hl=2 l=inf  cons: SEQUENCE          \n  238:d=119 hl=2 l=inf  cons: SEQUENCE          \n  240:d=120 hl=2 l=inf  cons: SEQUENCE          \n  242:d=121 hl=2 l=inf  cons: SEQUENCE          \n  244:d=122 hl=2 l=inf  cons: SEQUENCE          \n  246:d=123 hl=2 l=inf  cons: SEQUENCE          \n  248:d=124 hl=2 l=inf  cons: SEQUENCE          \n  250:d=125 hl=2 l=inf  cons: SEQUENCE          \n  252:d=126 hl=2 l=inf  cons: SEQUENCE          \n  254:d=127 hl=2 l=inf  cons: SEQUENCE          \n  256:d=128 hl=2 l=inf  cons: SEQUENCE          \nBAD RECURSION DEPTH\n"),
    ];

    #[test]
    fn every_type_prints_as_the_oracle_printed_it() {
        for &(hex, options, code, expected) in GOLDEN {
            let der: Vec<u8> = (0..hex.len() / 2)
                .filter_map(|at| u8::from_str_radix(hex.get(2 * at..2 * at + 2)?, 16).ok())
                .collect();
            let dump = match options {
                [.., "-dump"] | ["-dump", ..] => Dump::All,
                ["-dlimit", limit] => Dump::First(limit.parse().unwrap_or(0)),
                _ => Dump::Off,
            };
            let mut out = Vec::new();
            let ok = ber::print(
                &der,
                options.contains(&"-i"),
                dump,
                &OidTable::default(),
                &mut out,
            );
            assert_eq!(
                (u8::from(!ok), String::from_utf8_lossy(&out).into_owned()),
                (code, expected.to_string()),
                "{hex} {options:?}"
            );
        }
    }

    #[test]
    fn an_offset_at_the_end_is_out_of_range() {
        use crate::commands::testing::run;
        assert_eq!(
            run(&["asn1parse", "-genstr", "INT:5", "-offset", "3"], b""),
            (1, String::new(), "Error: offset out of range\n".into())
        );
        let (code, out, _) = run(&["asn1parse", "-genstr", "INT:5", "-offset", "2"], b"");
        assert_eq!((code, out.contains("Error in encoding")), (1, true));
    }

    #[test]
    fn dotted_text_is_read_as_openssl_reads_it() {
        assert_eq!(parse_dotted(b"1.2.3.4"), Some(vec![0x2a, 3, 4]));
        assert_eq!(parse_dotted(b"1.2.3.4."), Some(vec![0x2a, 3, 4]));
        assert_eq!(parse_dotted(b"1.2.03.4"), Some(vec![0x2a, 3, 4]));
        assert_eq!(parse_dotted(b"1.2..3"), Some(vec![0x2a, 0, 3]));
        assert_eq!(parse_dotted(b"1.2.3.4.."), Some(vec![0x2a, 3, 4, 0]));
        assert_eq!(parse_dotted(b"1..2"), Some(vec![0x28, 2]));
        assert_eq!(
            parse_dotted(b"2.340282366920938463463374607431768211456"),
            Some([&[0x84][..], &[0x80; 17], &[0x50]].concat())
        );
        let long = format!("1.2{}", ".1".repeat(200));
        assert_eq!(
            parse_dotted(long.as_bytes()).map(|contents| contents.len()),
            Some(201)
        );
        for bad in ["01.2", ".1.2", "3.1", "1.40", "1", ""] {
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

    /// The generator finds a name the way the oracle looks one up: short
    /// names, the file's and the built-in table's, before long names, and
    /// names before numbers.
    #[test]
    fn generator_names_find_the_oid_files_objects() {
        let oid =
            |table: &OidTable, name: &str| table.object(name.as_bytes()).map(|oid| oid.to_string());
        let mut table = OidTable::default();
        table.load(b"1.2.3.4 myShort My Long Name\n");
        assert_eq!(oid(&table, "myShort").as_deref(), Some("1.2.3.4"));
        assert_eq!(oid(&table, "My Long Name").as_deref(), Some("1.2.3.4"));
        assert_eq!(oid(&table, "myshort"), None);
        assert_eq!(oid(&table, "CN").as_deref(), Some("2.5.4.3"));
        let mut table = OidTable::default();
        table.load(b"1.2.3.5 y x\n1.2.3.4 x Foo\n");
        assert_eq!(oid(&table, "x").as_deref(), Some("1.2.3.4"));
        let mut table = OidTable::default();
        table.load(b"1.2.3.4 commonName bar\n");
        assert_eq!(oid(&table, "commonName").as_deref(), Some("1.2.3.4"));
        let mut table = OidTable::default();
        table.load(b"1.2.3.4 foo CN\n");
        assert_eq!(oid(&table, "CN").as_deref(), Some("2.5.4.3"));
        let mut table = OidTable::default();
        table.load(b"1.2.3.4 1.2.3.9 Long\n");
        assert_eq!(oid(&table, "1.2.3.9").as_deref(), Some("1.2.3.4"));
        assert_eq!(oid(&table, "1.2.3.8").as_deref(), Some("1.2.3.8"));
    }
}
