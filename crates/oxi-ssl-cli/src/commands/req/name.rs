//! The subject and attributes of a new request: `-subj`, or the
//! `distinguished_name` and `attributes` sections the `req` section names,
//! asked for on stdin unless it says `prompt = no`.
//!
//! With `prompt = no` each line of a section is a field and its value,
//! which may be empty where the field's row of the string table allows
//! it. Else
//! each line is a field and the prompt for it, and `FIELD_default`,
//! `FIELD_min`, `FIELD_max` and `FIELD_value` give its default, its length
//! bounds and a value that is not asked for. A field's name loses any text
//! up to its first `.`, `:` or `,`, so a field can repeat, and a `+`
//! before it joins the RDN before. `-batch` asks nothing and takes the
//! defaults.

use oxi_ssl::asn1::Tag;
use oxi_ssl::x509::{Any, AttributeTypeAndValue, AttributeValue, Name, RequestAttribute};

use super::{Request, Settings, Stop, config_value, parse_subject};
use crate::Io;
use crate::config::Section;
use crate::dn;

/// The longest answer the oracle reads, without its newline.
const LINE_MAX: usize = 1023;

const HEADER: &str = "You are about to be asked to enter information that will be incorporated
into your certificate request.
What you are about to enter is what is called a Distinguished Name or a DN.
There are quite a few fields but you can leave some blank
For some fields there will be a default value,
If you enter '.', the field will be left blank.
-----";

/// Making the subject or attributes failed, and `Error making
/// certificate request` closes it.
enum Failed {
    Making,
}

/// The subject and, for a request, the attributes: from `-subj` alone, or
/// from the configuration's sections.
pub(super) fn subject_and_attributes(
    request: &Request<'_>,
    settings: &Settings,
    io: &mut Io<'_>,
) -> Result<(Name, Vec<RequestAttribute>), Stop> {
    if let Some(text) = request.subj {
        return Ok((parse_subject(text, settings.strings, io)?, Vec::new()));
    }
    match from_config(request, settings, io) {
        Ok(made) => Ok(made),
        Err(Failed::Making) => {
            say!(io.stderr, "Error making certificate request");
            Err(Stop(1))
        }
    }
}

fn from_config(
    request: &Request<'_>,
    settings: &Settings,
    io: &mut Io<'_>,
) -> Result<(Name, Vec<RequestAttribute>), Failed> {
    let prompt = config_value(settings, b"prompt") != Some(b"no");
    let dn_section = section(settings, b"distinguished_name", io)?;
    let attribute_section = if request.makes_certificate() {
        None
    } else {
        section(settings, b"attributes", io)?
    };
    let mut rdns: Vec<Vec<AttributeTypeAndValue>> = Vec::new();
    let mut attributes = Vec::new();
    if prompt {
        if !request.batch {
            say!(io.stderr, HEADER);
        }
        let mut asker = Asker {
            batch: request.batch,
            io,
        };
        for field in fields(dn_section) {
            let Some(value) = asker.ask(&field, dn_section)? else {
                continue;
            };
            let entry =
                dn::entry_with(&field.oid, &value, settings.strings).map_err(|_| Failed::Making)?;
            push(
                &mut rdns,
                field.joined,
                AttributeTypeAndValue::new(field.oid, entry),
            );
        }
        if rdns.is_empty() {
            say!(
                asker.io.stderr,
                "Error: No objects specified in config file"
            );
            return Err(Failed::Making);
        }
        if let Some(section) = attribute_section {
            let attribute_fields = fields(Some(section));
            if !attribute_fields.is_empty() && !request.batch {
                say!(
                    asker.io.stderr,
                    "\nPlease enter the following 'extra' attributes\nto be sent with your certificate request"
                );
            }
            for field in attribute_fields {
                let Some(value) = asker.ask(&field, Some(section))? else {
                    continue;
                };
                attributes.push(attribute(&field.oid, &value, settings)?);
            }
        }
    } else {
        let Some(section) = dn_section.filter(|section| !section.values().is_empty()) else {
            say!(io.stderr, "Error: No objects specified in config file");
            return Err(Failed::Making);
        };
        for (name, value) in section.values() {
            let (field, joined) = field_name(name);
            let oid = dn::field(field).ok_or(Failed::Making)?;
            let entry =
                dn::entry_with(&oid, value, settings.strings).map_err(|_| Failed::Making)?;
            push(&mut rdns, joined, AttributeTypeAndValue::new(oid, entry));
        }
        for (name, value) in attribute_section.map(Section::values).unwrap_or_default() {
            let (field, _) = field_name(name);
            let oid = dn::field(field).ok_or(Failed::Making)?;
            attributes.push(attribute(&oid, value, settings)?);
        }
    }
    let name = dn::name_of(rdns).ok_or(Failed::Making)?;
    Ok((name, attributes))
}

/// The section a `req` setting names, `None` when the setting is absent.
fn section<'s>(
    settings: &'s Settings,
    setting: &[u8],
    io: &mut Io<'_>,
) -> Result<Option<&'s Section>, Failed> {
    let Some(name) = config_value(settings, setting) else {
        return Ok(None);
    };
    match settings.config.section(name) {
        Some(section) => Ok(Some(section)),
        None => {
            say!(io.stderr, "Unable to get '", name, "' section");
            Err(Failed::Making)
        }
    }
}

/// A field's name without the text up to its first `.`, `:` or `,`, and
/// whether a `+` before it joins it to the RDN before.
fn field_name(name: &[u8]) -> (&[u8], bool) {
    let mut field = name;
    if let Some(cut) = field
        .iter()
        .position(|&byte| matches!(byte, b'.' | b':' | b','))
        && cut + 1 < field.len()
    {
        field = &field[cut + 1..];
    }
    match field.strip_prefix(b"+") {
        Some(rest) => (rest, true),
        None => (field, false),
    }
}

/// One field to ask for: its line's name, its object, its prompt, and
/// whether it joins the RDN before.
struct Field {
    name: Vec<u8>,
    oid: oxi_ssl::asn1::ObjectIdentifier,
    prompt: Vec<u8>,
    joined: bool,
}

/// The fields of a prompting section: each line but the `_default`,
/// `_min`, `_max` and `_value` ones, skipping names that name no object.
fn fields(section: Option<&Section>) -> Vec<Field> {
    let mut found = Vec::new();
    for (name, prompt) in section.map(Section::values).unwrap_or_default() {
        if [&b"_default"[..], b"_min", b"_max", b"_value"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        {
            continue;
        }
        let (field, joined) = field_name(name);
        let Some(oid) = dn::field(field) else {
            continue;
        };
        found.push(Field {
            name: name.clone(),
            oid,
            prompt: prompt.clone(),
            joined,
        });
    }
    found
}

/// A `_min` or `_max` bound as the oracle reads one: white space, then
/// decimal digits, with no sign, read into a C `long`, which stops at its
/// largest, and kept in an `int`, which takes the low 32 bits. No digits
/// read as 0, and a bound below 0 is none.
fn bound(text: &[u8]) -> i64 {
    let text = super::trim(text);
    let mut value: i64 = 0;
    for &digit in text.iter().take_while(|byte| byte.is_ascii_digit()) {
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(digit - b'0'));
    }
    i64::from(value as i32)
}

/// Asks for fields on stdin, or takes their defaults under `-batch`.
struct Asker<'a, 'io> {
    batch: bool,
    io: &'a mut Io<'io>,
}

impl Asker<'_, '_> {
    /// The value of `field`, or `None` when it is left out.
    fn ask(&mut self, field: &Field, section: Option<&Section>) -> Result<Option<Vec<u8>>, Failed> {
        let setting = |suffix: &[u8]| {
            let key = [field.name.as_slice(), suffix].concat();
            section.and_then(|section| section.get(&key))
        };
        let default = setting(b"_default").unwrap_or_default();
        let fixed = setting(b"_value");
        let least = setting(b"_min").map_or(-1, bound);
        let most = setting(b"_max").map_or(-1, bound);
        loop {
            if !self.batch {
                let _ = self.io.stderr.write_all(&field.prompt);
                say_raw(self.io, b" [");
                say_raw(self.io, default);
                say_raw(self.io, b"]:");
            }
            let value: Vec<u8> = if let Some(fixed) = fixed {
                say!(self.io.stderr, fixed);
                fixed.to_vec()
            } else if self.batch {
                if default.is_empty() {
                    return Ok(None);
                }
                default.to_vec()
            } else {
                let line = match self.io.stdin.read_line(LINE_MAX) {
                    Ok(Some(line)) => line,
                    _ => return Err(Failed::Making),
                };
                if line.last() != Some(&b'\n') {
                    say!(self.io.stderr, "Missing newline at end of input");
                    return Err(Failed::Making);
                }
                let typed = &line[..line.len() - 1];
                // Windows reads stdin as text, where CRLF ends a line as LF
                // does; elsewhere the CR is part of the answer.
                let typed = if cfg!(windows) {
                    typed.strip_suffix(b"\r").unwrap_or(typed)
                } else {
                    typed
                };
                if typed.is_empty() {
                    if default.is_empty() {
                        return Ok(None);
                    }
                    default.to_vec()
                } else if typed == b"." {
                    return Ok(None);
                } else {
                    typed.to_vec()
                }
            };
            let length = i64::try_from(value.len()).unwrap_or(i64::MAX);
            if length < least {
                say!(
                    self.io.stderr,
                    "String too short, must be at least ",
                    least.to_string(),
                    " bytes long"
                );
            } else if most >= 0 && length > most {
                say!(
                    self.io.stderr,
                    "String too long, must be at most ",
                    most.to_string(),
                    " bytes long"
                );
            } else {
                return Ok(Some(value));
            }
            if self.batch || fixed.is_some() {
                return Err(Failed::Making);
            }
        }
    }
}

/// Writes bytes to stderr with no newline.
fn say_raw(io: &mut Io<'_>, bytes: &[u8]) {
    let _ = io.stderr.write_all(bytes);
}

/// The attribute `value` gives `oid`: typed as a challengePassword or
/// unstructuredName when it is one, else kept as the string it reads as.
fn attribute(
    oid: &oxi_ssl::asn1::ObjectIdentifier,
    value: &[u8],
    settings: &Settings,
) -> Result<RequestAttribute, Failed> {
    let entry = dn::entry_with(oid, value, settings.strings).map_err(|_| Failed::Making)?;
    Ok(if *oid == RequestAttribute::CHALLENGE_PASSWORD {
        RequestAttribute::ChallengePassword(entry)
    } else if *oid == RequestAttribute::UNSTRUCTURED_NAME {
        RequestAttribute::UnstructuredName(vec![entry])
    } else {
        RequestAttribute::Other {
            oid: oid.clone(),
            values: vec![any(&entry)],
        }
    })
}

/// A string value as an element.
fn any(value: &AttributeValue) -> Any {
    let universal = |number| Tag::new(oxi_ssl::asn1::Class::Universal, false, number);
    match value {
        AttributeValue::Printable(text) => Any::new(Tag::PRINTABLE_STRING, text.as_bytes()),
        AttributeValue::Ia5(text) => Any::new(Tag::IA5_STRING, text.as_bytes()),
        AttributeValue::Teletex(octets) => Any::new(universal(20), octets),
        AttributeValue::Bmp(text) => {
            let octets: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
            Any::new(universal(30), &octets)
        }
        AttributeValue::Universal(text) => {
            let octets: Vec<u8> = text
                .chars()
                .flat_map(|c| u32::from(c).to_be_bytes())
                .collect();
            Any::new(universal(28), &octets)
        }
        _ => Any::new(
            Tag::UTF8_STRING,
            value.as_str().unwrap_or_default().as_bytes(),
        ),
    }
}

/// Adds `pair` to a new RDN, or to the last one when `joined`.
fn push(rdns: &mut Vec<Vec<AttributeTypeAndValue>>, joined: bool, pair: AttributeTypeAndValue) {
    match rdns.last_mut() {
        Some(last) if joined => last.push(pair),
        _ => rdns.push(vec![pair]),
    }
}
