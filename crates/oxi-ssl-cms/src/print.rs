//! The text `openssl pkcs7 -print_certs` writes for the certificates a
//! message carries, and the text `openssl cms -cmsout -print` writes for a
//! whole message.
//!
//! `cms -print` walks the message by its ASN.1 types, one line a field: a
//! structure's fields two spaces in, a CHOICE named `d.` and its
//! alternative, an element of a SET OF or SEQUENCE OF with no line of its
//! own and its fields four spaces in, a blank line between elements, octets
//! as a hex dump, and a value of open type by its universal type. The types
//! are a table here (`Ty` and its fields); one walker prints any of them
//! from the DER of the message. The formats come from 4.1.1's output on the
//! fixtures (docs/research/cms-oracle.md).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use oxi_ssl_asn1::ObjectIdentifier;
use oxi_ssl_x509::name::object_name;
use oxi_ssl_x509::{Certificate, Name, NameContext, NameFlags};

use crate::{ContentInfo, Error, SignedData, oid};

impl SignedData {
    /// What `openssl pkcs7 -print_certs` writes for each certificate the
    /// message carries, in the order read: a `subject=` and an `issuer=`
    /// line with the names printed under `flags` (`-nameopt`;
    /// [`NameFlags::DEFAULT`] when none is given), the certificate in PEM,
    /// and a blank line. The CRLs it prints after them are `openssl crl
    /// -text`'s, left to the command.
    pub fn print_certificates(&self, flags: NameFlags) -> Vec<u8> {
        let mut out = Vec::new();
        for certificate in self.certificates() {
            print_certificate(&mut out, certificate, flags);
        }
        out
    }
}

fn print_certificate(out: &mut Vec<u8>, certificate: &Certificate, flags: NameFlags) {
    name_line(out, b"subject=", certificate.subject(), flags);
    name_line(out, b"issuer=", certificate.issuer(), flags);
    out.extend_from_slice(certificate.to_pem().as_bytes());
    out.push(b'\n');
}

fn name_line(out: &mut Vec<u8>, label: &[u8], name: &Name, flags: NameFlags) {
    out.extend_from_slice(label);
    if flags.is_multiline() {
        out.push(b'\n');
    }
    out.extend_from_slice(&name.print(flags, NameContext::Field));
    out.push(b'\n');
}

impl ContentInfo {
    /// What `openssl cms -cmsout -print` writes for the message: every
    /// field of every content type and recipient kind, certificates and
    /// CRLs included, names as `-nameopt` prints them by default.
    ///
    /// The message is walked as read, BER included, so the elements of
    /// every SET OF come out in the order they were sent, as OpenSSL
    /// prints them.
    ///
    /// # Errors
    ///
    /// None for a parsed message; the `Result` leaves room for a message
    /// built by hand.
    pub fn print(&self) -> Result<Vec<u8>, Error> {
        let mut printer = Printer {
            out: Vec::new(),
            indented_names: true,
        };
        if let Some(info) = Cursor::new(self.to_ber()).next() {
            printer.push("CMS_ContentInfo: \n");
            printer.content_info(2, info.contents);
        }
        Ok(printer.out)
    }
}

/// The types [`print_item`] prints, by the names `openssl asn1parse -item`
/// gives them.
pub const ITEMS: [&str; 3] = ["CMS_ContentInfo", "X509", "X509_CRL"];

/// What `openssl asn1parse -item NAME` writes for `der`, one value of the
/// type [`ITEMS`] names, by the same walk as [`ContentInfo::print`]: the
/// type's name, then its fields. `None` for another name, or for no
/// element. The caller checks that the DER holds a value of the type.
pub fn print_item(name: &str, der: &[u8]) -> Option<Vec<u8>> {
    let element = Cursor::new(der).next()?;
    let mut printer = Printer {
        out: Vec::new(),
        indented_names: false,
    };
    match name {
        "CMS_ContentInfo" => {
            printer.push("CMS_ContentInfo: \n");
            printer.content_info(2, element.contents);
        }
        "X509" => printer.field(0, name, CERTIFICATE, element),
        "X509_CRL" => printer.field(0, name, CRL, element),
        _ => return None,
    }
    Some(printer.out)
}

/// A field's tag in its structure.
#[derive(Clone, Copy)]
enum Tagging {
    /// The type's own tag.
    Own,
    /// `[n] IMPLICIT`: the contents are the type's.
    Implicit(u32),
    /// `[n] EXPLICIT`: one element of the type inside.
    Explicit(u32),
}

/// When a field may be left out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Presence {
    Required,
    Optional,
    /// A BOOLEAN DEFAULT FALSE, printed FALSE when left out.
    DefaultFalse,
}

/// An ASN.1 type as `cms -print` prints it.
#[derive(Clone, Copy)]
enum Ty {
    Integer,
    Oid,
    Octets,
    Bits,
    Boolean,
    Time,
    Name,
    /// SubjectPublicKeyInfo, printed under the type name X509_PUBKEY.
    PublicKey,
    /// An open type, printed by its universal type.
    Any,
    Seq(&'static [Field]),
    Choice(&'static [Alt]),
    SetOf(&'static Ty),
    SeqOf(&'static Ty),
    /// An attribute's values: a SET OF an open type.
    Values,
}

#[derive(Clone, Copy)]
struct Field {
    name: &'static str,
    tagging: Tagging,
    presence: Presence,
    ty: Ty,
}

#[derive(Clone, Copy)]
struct Alt {
    name: &'static str,
    tagging: Tagging,
    ty: Ty,
}

const fn req(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        tagging: Tagging::Own,
        presence: Presence::Required,
        ty,
    }
}

const fn opt(name: &'static str, ty: Ty) -> Field {
    Field {
        name,
        tagging: Tagging::Own,
        presence: Presence::Optional,
        ty,
    }
}

const fn implicit(name: &'static str, number: u32, ty: Ty) -> Field {
    Field {
        name,
        tagging: Tagging::Implicit(number),
        presence: Presence::Optional,
        ty,
    }
}

const fn explicit(name: &'static str, number: u32, presence: Presence, ty: Ty) -> Field {
    Field {
        name,
        tagging: Tagging::Explicit(number),
        presence,
        ty,
    }
}

const fn alt(name: &'static str, tagging: Tagging, ty: Ty) -> Alt {
    Alt { name, tagging, ty }
}

const ALGORITHM: Ty = Ty::Seq(&[req("algorithm", Ty::Oid), opt("parameter", Ty::Any)]);
const PUBLIC_KEY_FIELDS: &[Field] = &[req("algor", ALGORITHM), req("public_key", Ty::Bits)];
const ATTRIBUTE: Ty = Ty::Seq(&[req("object", Ty::Oid), req("set", Ty::Values)]);
const EXTENSION: Ty = Ty::Seq(&[
    req("object", Ty::Oid),
    Field {
        name: "critical",
        tagging: Tagging::Own,
        presence: Presence::DefaultFalse,
        ty: Ty::Boolean,
    },
    req("value", Ty::Octets),
]);
const ISSUER_AND_SERIAL: Ty = Ty::Seq(&[req("issuer", Ty::Name), req("serialNumber", Ty::Integer)]);
const CERTIFICATE_ID: Ty = Ty::Choice(&[
    alt("issuerAndSerialNumber", Tagging::Own, ISSUER_AND_SERIAL),
    alt("subjectKeyIdentifier", Tagging::Implicit(0), Ty::Octets),
]);
const OTHER_KEY_ATTRIBUTE: Ty = Ty::Seq(&[req("keyAttrId", Ty::Oid), opt("keyAttr", Ty::Any)]);
const CERTIFICATE: Ty = Ty::Seq(&[
    req(
        "cert_info",
        Ty::Seq(&[
            explicit("version", 0, Presence::Optional, Ty::Integer),
            req("serialNumber", Ty::Integer),
            req("signature", ALGORITHM),
            req("issuer", Ty::Name),
            req(
                "validity",
                Ty::Seq(&[req("notBefore", Ty::Time), req("notAfter", Ty::Time)]),
            ),
            req("subject", Ty::Name),
            req("key", Ty::PublicKey),
            implicit("issuerUID", 1, Ty::Bits),
            implicit("subjectUID", 2, Ty::Bits),
            explicit("extensions", 3, Presence::Optional, Ty::SeqOf(&EXTENSION)),
        ]),
    ),
    req("sig_alg", ALGORITHM),
    req("signature", Ty::Bits),
]);
const CRL: Ty = Ty::Seq(&[
    req(
        "crl",
        Ty::Seq(&[
            opt("version", Ty::Integer),
            req("sig_alg", ALGORITHM),
            req("issuer", Ty::Name),
            req("lastUpdate", Ty::Time),
            opt("nextUpdate", Ty::Time),
            opt(
                "revoked",
                Ty::SeqOf(&Ty::Seq(&[
                    req("serialNumber", Ty::Integer),
                    req("revocationDate", Ty::Time),
                    opt("extensions", Ty::SeqOf(&EXTENSION)),
                ])),
            ),
            explicit("extensions", 0, Presence::Optional, Ty::SeqOf(&EXTENSION)),
        ]),
    ),
    req("sig_alg", ALGORITHM),
    req("signature", Ty::Bits),
]);
const CERTIFICATE_CHOICE: Ty = Ty::Choice(&[
    alt("certificate", Tagging::Own, CERTIFICATE),
    alt("extendedCertificate", Tagging::Implicit(0), Ty::Any),
    alt("v1AttrCert", Tagging::Implicit(1), Ty::Any),
    alt("v2AttrCert", Tagging::Implicit(2), Ty::Any),
    alt("other", Tagging::Implicit(3), Ty::Any),
]);
const REVOCATION_CHOICE: Ty = Ty::Choice(&[
    alt("crl", Tagging::Own, CRL),
    alt("other", Tagging::Implicit(1), Ty::Any),
]);
const ENCAPSULATED_CONTENT: Ty = Ty::Seq(&[
    req("eContentType", Ty::Oid),
    explicit("eContent", 0, Presence::Optional, Ty::Octets),
]);
const SIGNER_INFO: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req("sid", CERTIFICATE_ID),
    req("digestAlgorithm", ALGORITHM),
    implicit("signedAttrs", 0, Ty::SetOf(&ATTRIBUTE)),
    req("signatureAlgorithm", ALGORITHM),
    req("signature", Ty::Octets),
    implicit("unsignedAttrs", 1, Ty::SetOf(&ATTRIBUTE)),
]);
const SIGNED_DATA: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req("digestAlgorithms", Ty::SetOf(&ALGORITHM)),
    req("encapContentInfo", ENCAPSULATED_CONTENT),
    implicit("certificates", 0, Ty::SetOf(&CERTIFICATE_CHOICE)),
    implicit("crls", 1, Ty::SetOf(&REVOCATION_CHOICE)),
    req("signerInfos", Ty::SetOf(&SIGNER_INFO)),
]);
const ORIGINATOR_INFO: Ty = Ty::Seq(&[
    implicit("certificates", 0, Ty::SetOf(&CERTIFICATE_CHOICE)),
    implicit("crls", 1, Ty::SetOf(&REVOCATION_CHOICE)),
]);
const KTRI: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req("rid", CERTIFICATE_ID),
    req("keyEncryptionAlgorithm", ALGORITHM),
    req("encryptedKey", Ty::Octets),
]);
const KARI: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    explicit(
        "originator",
        0,
        Presence::Required,
        Ty::Choice(&[
            alt("issuerAndSerialNumber", Tagging::Own, ISSUER_AND_SERIAL),
            alt("subjectKeyIdentifier", Tagging::Implicit(0), Ty::Octets),
            alt(
                "originatorKey",
                Tagging::Implicit(1),
                Ty::Seq(&[req("algorithm", ALGORITHM), req("publicKey", Ty::Bits)]),
            ),
        ]),
    ),
    explicit("ukm", 1, Presence::Optional, Ty::Octets),
    req("keyEncryptionAlgorithm", ALGORITHM),
    req(
        "recipientEncryptedKeys",
        Ty::SeqOf(&Ty::Seq(&[
            req(
                "rid",
                Ty::Choice(&[
                    alt("issuerAndSerialNumber", Tagging::Own, ISSUER_AND_SERIAL),
                    alt(
                        "rKeyId",
                        Tagging::Implicit(0),
                        Ty::Seq(&[
                            req("subjectKeyIdentifier", Ty::Octets),
                            opt("date", Ty::Time),
                            opt("other", OTHER_KEY_ATTRIBUTE),
                        ]),
                    ),
                ]),
            ),
            req("encryptedKey", Ty::Octets),
        ])),
    ),
]);
const KEKRI: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req(
        "kekid",
        Ty::Seq(&[
            req("keyIdentifier", Ty::Octets),
            opt("date", Ty::Time),
            opt("other", OTHER_KEY_ATTRIBUTE),
        ]),
    ),
    req("keyEncryptionAlgorithm", ALGORITHM),
    req("encryptedKey", Ty::Octets),
]);
const PWRI: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    implicit("keyDerivationAlgorithm", 0, ALGORITHM),
    req("keyEncryptionAlgorithm", ALGORITHM),
    req("encryptedKey", Ty::Octets),
]);
const KEMRI: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req("rid", CERTIFICATE_ID),
    req("kem", ALGORITHM),
    req("kemct", Ty::Octets),
    req("kdf", ALGORITHM),
    req("kekLength", Ty::Integer),
    explicit("ukm", 0, Presence::Optional, Ty::Octets),
    req("wrap", ALGORITHM),
    req("encryptedKey", Ty::Octets),
]);
/// OtherRecipientInfo: its value, KEMRecipientInfo or another, is printed
/// by [`Printer::ori`].
const ORI: Ty = Ty::Seq(&[]);
const RECIPIENT_INFO: Ty = Ty::Choice(&[
    alt("ktri", Tagging::Own, KTRI),
    alt("kari", Tagging::Implicit(1), KARI),
    alt("kekri", Tagging::Implicit(2), KEKRI),
    alt("pwri", Tagging::Implicit(3), PWRI),
    alt("ori", Tagging::Implicit(4), ORI),
]);
const ENCRYPTED_CONTENT: Ty = Ty::Seq(&[
    req("contentType", Ty::Oid),
    req("contentEncryptionAlgorithm", ALGORITHM),
    implicit("encryptedContent", 0, Ty::Octets),
]);
const ENVELOPED_DATA: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    implicit("originatorInfo", 0, ORIGINATOR_INFO),
    req("recipientInfos", Ty::SetOf(&RECIPIENT_INFO)),
    req("encryptedContentInfo", ENCRYPTED_CONTENT),
    implicit("unprotectedAttrs", 1, Ty::SetOf(&ATTRIBUTE)),
]);
const AUTH_ENVELOPED_DATA: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    implicit("originatorInfo", 0, ORIGINATOR_INFO),
    req("recipientInfos", Ty::SetOf(&RECIPIENT_INFO)),
    req("authEncryptedContentInfo", ENCRYPTED_CONTENT),
    implicit("authAttrs", 1, Ty::SetOf(&ATTRIBUTE)),
    req("mac", Ty::Octets),
    implicit("unauthAttrs", 2, Ty::SetOf(&ATTRIBUTE)),
]);
const DIGESTED_DATA: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req("digestAlgorithm", ALGORITHM),
    req("encapContentInfo", ENCAPSULATED_CONTENT),
    req("digest", Ty::Octets),
]);
const ENCRYPTED_DATA: Ty = Ty::Seq(&[
    req("version", Ty::Integer),
    req("encryptedContentInfo", ENCRYPTED_CONTENT),
    implicit("unprotectedAttrs", 1, Ty::SetOf(&ATTRIBUTE)),
]);

/// One BER element: its identifier's class and constructed bit, its tag
/// number, the length of its header, its contents (without the
/// end-of-contents octets of an indefinite length), and its whole length.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    class: u8,
    constructed: bool,
    number: u32,
    header: usize,
    contents: &'a [u8],
    total: usize,
}

impl Tlv<'_> {
    fn universal(&self, number: u32) -> bool {
        self.class == 0 && self.number == number
    }

    fn context(&self, number: u32) -> bool {
        self.class == 2 && self.number == number
    }
}

/// A cursor over BER elements. Input it cannot read ends it: the message
/// was parsed, within its limits, before it is printed.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    fn peek(&self) -> Option<Tlv<'a>> {
        let (&first, mut rest) = self.rest.split_first()?;
        let mut number = u32::from(first & 0x1f);
        if number == 0x1f {
            number = 0;
            loop {
                let (&byte, after) = rest.split_first()?;
                rest = after;
                number = number.checked_mul(128)? | u32::from(byte & 0x7f);
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        let (&first_len, after) = rest.split_first()?;
        rest = after;
        let (len, end) = if first_len == 0x80 {
            // An indefinite length: the elements inside run to the
            // end-of-contents octets.
            let mut inner = Cursor::new(rest);
            while !inner.rest.starts_with(&[0, 0]) {
                inner.next()?;
            }
            let len = rest.len() - inner.rest.len();
            (len, len + 2)
        } else if first_len & 0x80 == 0 {
            (usize::from(first_len), usize::from(first_len))
        } else {
            let (bytes, after) = rest.split_at_checked(usize::from(first_len & 0x7f))?;
            rest = after;
            let len = bytes.iter().try_fold(0usize, |len, &byte| {
                len.checked_mul(256).map(|len| len | usize::from(byte))
            })?;
            (len, len)
        };
        let header = self.rest.len() - rest.len();
        let contents = rest.get(..len)?;
        Some(Tlv {
            class: first >> 6,
            constructed: first & 0x20 != 0,
            number,
            header,
            contents,
            total: header + end,
        })
    }

    fn next(&mut self) -> Option<Tlv<'a>> {
        let tlv = self.peek()?;
        self.rest = self.rest.get(tlv.total..)?;
        Some(tlv)
    }
}

/// Whether `tlv` is a value of `ty` under its own tag.
fn is(ty: Ty, tlv: &Tlv<'_>) -> bool {
    match ty {
        Ty::Integer => tlv.universal(2),
        Ty::Oid => tlv.universal(6),
        Ty::Octets => tlv.universal(4),
        Ty::Bits => tlv.universal(3),
        Ty::Boolean => tlv.universal(1),
        Ty::Time => tlv.universal(23) || tlv.universal(24),
        Ty::Name | Ty::PublicKey | Ty::Seq(_) | Ty::SeqOf(_) => tlv.universal(16),
        Ty::SetOf(_) | Ty::Values => tlv.universal(17),
        Ty::Choice(alts) => alts.iter().any(|alt| tagged(alt.tagging, alt.ty, tlv)),
        Ty::Any => true,
    }
}

/// Whether `tlv` is a value of `ty` under `tagging`.
fn tagged(tagging: Tagging, ty: Ty, tlv: &Tlv<'_>) -> bool {
    match tagging {
        Tagging::Own => is(ty, tlv),
        Tagging::Implicit(number) | Tagging::Explicit(number) => tlv.context(number),
    }
}

struct Printer {
    out: Vec<u8>,
    /// Whether a Name follows its field's name after as many spaces as
    /// the indent, with `-nameopt`'s default flags, as `cms -print` writes
    /// it; `asn1parse -item` writes it right after, in the old form
    /// (`X509_NAME_print`).
    indented_names: bool,
}

impl Printer {
    fn push(&mut self, text: &str) {
        self.out.extend_from_slice(text.as_bytes());
    }

    fn spaces(&mut self, count: usize) {
        self.out.resize(self.out.len() + count, b' ');
    }

    fn line(&mut self, indent: usize, text: &str) {
        self.spaces(indent);
        self.push(text);
        self.push("\n");
    }

    /// ContentInfo's fields: the content type, and the content it names.
    fn content_info(&mut self, indent: usize, contents: &[u8]) {
        let mut fields = Cursor::new(contents);
        let Some(content_type) = fields.next() else {
            return;
        };
        self.field(indent, "contentType", Ty::Oid, content_type);
        let Some(content) = fields
            .next()
            .and_then(|wrapper| Cursor::new(wrapper.contents).next())
        else {
            self.line(indent, "d.other: <ABSENT>");
            return;
        };
        let named = [
            (oid::DATA, "d.data", Ty::Octets),
            (oid::SIGNED_DATA, "d.signedData", SIGNED_DATA),
            (oid::ENVELOPED_DATA, "d.envelopedData", ENVELOPED_DATA),
            (oid::DIGESTED_DATA, "d.digestedData", DIGESTED_DATA),
            (oid::ENCRYPTED_DATA, "d.encryptedData", ENCRYPTED_DATA),
            (
                oid::AUTH_ENVELOPED_DATA,
                "d.authEnvelopedData",
                AUTH_ENVELOPED_DATA,
            ),
        ];
        let oid = oid_of(content_type.contents);
        match named.iter().find(|(known, ..)| Some(known) == oid.as_ref()) {
            Some(&(_, name, ty)) => self.field(indent, name, ty, content),
            None => self.field(indent, "d.other", Ty::Any, content),
        }
    }

    /// The fields of a SEQUENCE whose contents are `contents`.
    fn fields(&mut self, indent: usize, fields: &[Field], contents: &[u8]) {
        let mut cursor = Cursor::new(contents);
        for field in fields {
            match cursor
                .peek()
                .filter(|tlv| tagged(field.tagging, field.ty, tlv))
            {
                Some(tlv) => {
                    cursor.next();
                    let inner = match field.tagging {
                        Tagging::Explicit(_) => Cursor::new(tlv.contents).next(),
                        _ => Some(tlv),
                    };
                    match inner {
                        Some(inner) => self.field(indent, field.name, field.ty, inner),
                        None => self.absent(indent, field.name, field.ty),
                    }
                }
                None if field.presence == Presence::DefaultFalse => {
                    self.line(indent, &format!("{}: FALSE", field.name));
                }
                None => self.absent(indent, field.name, field.ty),
            }
        }
    }

    fn absent(&mut self, indent: usize, name: &str, ty: Ty) {
        if matches!(ty, Ty::SetOf(_) | Ty::SeqOf(_) | Ty::Values) {
            self.line(indent, &format!("{name}:"));
            self.line(indent + 2, "<ABSENT>");
        } else {
            self.line(indent, &format!("{name}: <ABSENT>"));
        }
    }

    /// One field: its name and its value of type `ty`, whose element,
    /// under whatever implicit tag, is `tlv`.
    fn field(&mut self, indent: usize, name: &str, ty: Ty, tlv: Tlv<'_>) {
        match ty {
            Ty::Integer => self.line(indent, &format!("{name}: {}", integer(tlv.contents))),
            Ty::Oid => self.line(indent, &format!("{name}: {}", object(tlv.contents))),
            Ty::Boolean => self.line(indent, &format!("{name}: {}", boolean(tlv.contents))),
            Ty::Time => self.line(indent, &format!("{name}: {}", time(&tlv))),
            Ty::Octets => {
                self.line(indent, &format!("{name}: "));
                self.dump(indent + 2, &octets(&tlv));
            }
            Ty::Bits => {
                let (unused, bits) = tlv.contents.split_first().unwrap_or((&0, &[]));
                self.line(indent, &format!("{name}:  ({unused} unused bits)"));
                self.dump(indent + 2, bits);
            }
            Ty::Name => {
                self.spaces(indent);
                self.push(&format!("{name}: "));
                let text = if self.indented_names {
                    self.spaces(indent);
                    name_text(&tlv, NameFlags::DEFAULT, NameContext::Field)
                } else {
                    name_text(&tlv, NameFlags::COMPAT, NameContext::Indented(0))
                };
                self.push(&text);
                self.push("\n");
            }
            Ty::PublicKey => {
                self.spaces(indent);
                self.push(&format!("{name}: "));
                self.spaces(indent);
                self.push("X509_PUBKEY: \n");
                self.fields(indent + 2, PUBLIC_KEY_FIELDS, tlv.contents);
            }
            Ty::Any => {
                self.spaces(indent);
                self.push(&format!("{name}: "));
                self.any(indent, &tlv);
            }
            Ty::Seq(fields) => {
                self.line(indent, &format!("{name}: "));
                self.fields(indent + 2, fields, tlv.contents);
            }
            Ty::Choice(alts) => {
                let Some(alt) = alts.iter().find(|alt| tagged(alt.tagging, alt.ty, &tlv)) else {
                    self.line(indent, &format!("{name}: <ABSENT>"));
                    return;
                };
                self.alternative(indent, alt, tlv);
            }
            Ty::SetOf(element) | Ty::SeqOf(element) => {
                self.line(indent, &format!("{name}:"));
                if tlv.contents.is_empty() {
                    self.line(indent + 2, "<EMPTY>");
                }
                let mut cursor = Cursor::new(tlv.contents);
                let mut first = true;
                while let Some(item) = cursor.next() {
                    if !first {
                        self.push("\n");
                    }
                    first = false;
                    self.element(indent + 2, *element, item);
                }
            }
            Ty::Values => {
                self.line(indent, &format!("{name}:"));
                let mut cursor = Cursor::new(tlv.contents);
                let mut first = true;
                while let Some(value) = cursor.next() {
                    if !first {
                        self.push("\n");
                    }
                    first = false;
                    self.spaces(indent + 2);
                    self.any(indent + 2, &value);
                }
            }
        }
    }

    /// A CHOICE's alternative, named `d.` and the alternative's name.
    fn alternative(&mut self, indent: usize, alt: &Alt, tlv: Tlv<'_>) {
        let name = format!("d.{}", alt.name);
        if alt.name == "ori" {
            self.line(indent, &format!("{name}: "));
            self.ori(indent + 2, tlv.contents);
            return;
        }
        let inner = match alt.tagging {
            Tagging::Explicit(_) => Cursor::new(tlv.contents).next(),
            _ => Some(tlv),
        };
        if let Some(inner) = inner {
            self.field(indent, &name, alt.ty, inner);
        }
    }

    /// An element of a SET OF or SEQUENCE OF: a structure's fields two
    /// spaces in with no line of its own, a CHOICE as a field.
    fn element(&mut self, indent: usize, ty: Ty, tlv: Tlv<'_>) {
        match ty {
            Ty::Seq(fields) => self.fields(indent + 2, fields, tlv.contents),
            Ty::Choice(alts) => {
                if let Some(alt) = alts.iter().find(|alt| tagged(alt.tagging, alt.ty, &tlv)) {
                    self.alternative(indent, alt, tlv);
                }
            }
            other => self.field(indent, "", other, tlv),
        }
    }

    /// OtherRecipientInfo's fields: the type, and KEMRecipientInfo's
    /// fields for `id-ori-kem` (RFC 9629).
    fn ori(&mut self, indent: usize, contents: &[u8]) {
        let mut cursor = Cursor::new(contents);
        let Some(ori_type) = cursor.next() else {
            return;
        };
        self.field(indent, "oriType", Ty::Oid, ori_type);
        let Some(value) = cursor.next() else {
            return;
        };
        if oid_of(ori_type.contents).as_ref() == Some(&oid::ORI_KEM) {
            self.field(indent, "d.kemri", KEMRI, value);
        } else {
            self.field(indent, "d.other", Ty::Any, value);
        }
    }

    /// A value of open type, after its label: by its universal type.
    fn any(&mut self, indent: usize, tlv: &Tlv<'_>) {
        if tlv.class != 0 {
            self.push("<UNKNOWN>\n");
            return;
        }
        match tlv.number {
            5 => self.push("NULL\n"),
            6 => {
                self.push(&format!("OBJECT:{}\n", object(tlv.contents)));
            }
            2 => {
                self.push(&format!("INTEGER:{}\n", integer(tlv.contents)));
            }
            1 => {
                self.push(&format!("BOOLEAN:{}\n", boolean(tlv.contents)));
            }
            4 => {
                self.push("OCTET STRING:\n");
                self.dump(indent + 2, &octets(tlv));
            }
            3 => {
                self.push("BIT STRING:\n");
                self.dump(indent + 2, tlv.contents.get(1..).unwrap_or_default());
            }
            23 => {
                self.push(&format!("UTCTIME:{}\n", time(tlv)));
            }
            24 => {
                self.push(&format!("GENERALIZEDTIME:{}\n", time(tlv)));
            }
            16 | 17 => {
                self.push(if tlv.number == 16 {
                    "SEQUENCE:\n"
                } else {
                    "SET:\n"
                });
                let encoding = encode_tlv(tlv);
                self.parse_dump(&encoding, 0, 0);
            }
            number => {
                let label = string_type(number).unwrap_or("UNKNOWN");
                self.push(&format!("{label}:"));
                for &byte in tlv.contents {
                    match byte {
                        b'\\' => self.push("\\\\"),
                        0..0x20 | 0x7f => self.push(&format!("\\{byte:02X}")),
                        _ => self.out.push(byte),
                    }
                }
                self.push("\n");
            }
        }
    }

    /// `openssl asn1parse`'s lines for the elements of `der`, which start
    /// `offset` bytes into the value printed, at nesting `depth`.
    fn parse_dump(&mut self, der: &[u8], offset: usize, depth: usize) {
        let mut cursor = Cursor::new(der);
        let mut at = offset;
        while let Some(tlv) = cursor.next() {
            let kind = if tlv.constructed { "cons" } else { "prim" };
            self.push(&format!(
                "{at:5}:d={depth:<2} hl={} l={:4} {kind}: ",
                tlv.header,
                tlv.contents.len()
            ));
            self.spaces(depth);
            self.push(&format!("{:<18}", type_name(&tlv)));
            if tlv.constructed {
                self.push("\n");
                self.parse_dump(tlv.contents, at + tlv.header, depth + 1);
            } else {
                self.push(&parse_value(&tlv));
                self.push("\n");
            }
            at += tlv.total;
        }
    }

    /// `BIO_dump_indent`'s lines for `bytes`: an offset, up to 16 bytes in
    /// hex, a byte fewer each four spaces of indent past four, a dash after
    /// the eighth, and the bytes as characters.
    fn dump(&mut self, indent: usize, bytes: &[u8]) {
        let width = 16 - indent.saturating_sub(4) / 4;
        for (row, chunk) in bytes.chunks(width).enumerate() {
            self.spaces(indent);
            self.push(&format!("{:04x} - ", row * width));
            for slot in 0..width {
                match chunk.get(slot) {
                    Some(byte) => {
                        let separator = if slot == 7 { '-' } else { ' ' };
                        self.push(&format!("{byte:02x}{separator}"));
                    }
                    None => self.push("   "),
                }
            }
            self.push("  ");
            for &byte in chunk {
                self.out.push(if (0x20..0x7f).contains(&byte) {
                    byte
                } else {
                    b'.'
                });
            }
            self.push("\n");
        }
    }
}

/// An OCTET STRING's octets, its segments joined when it is constructed.
fn octets(tlv: &Tlv<'_>) -> Vec<u8> {
    if !tlv.constructed {
        return tlv.contents.to_vec();
    }
    let mut out = Vec::new();
    let mut cursor = Cursor::new(tlv.contents);
    while let Some(segment) = cursor.next() {
        out.extend_from_slice(&octets(&segment));
    }
    out
}

/// The DER of `tlv` again.
fn encode_tlv(tlv: &Tlv<'_>) -> Vec<u8> {
    let class = match tlv.class {
        0 => oxi_ssl_asn1::Class::Universal,
        1 => oxi_ssl_asn1::Class::Application,
        2 => oxi_ssl_asn1::Class::ContextSpecific,
        _ => oxi_ssl_asn1::Class::Private,
    };
    let mut writer = oxi_ssl_asn1::Writer::new();
    writer.element(
        oxi_ssl_asn1::Tag::new(class, tlv.constructed, tlv.number),
        tlv.contents,
    );
    writer.into_vec()
}

/// The object identifier `contents` encode, if they do.
fn oid_of(contents: &[u8]) -> Option<ObjectIdentifier> {
    let mut writer = oxi_ssl_asn1::Writer::new();
    writer.element(oxi_ssl_asn1::Tag::OBJECT_IDENTIFIER, contents);
    oxi_ssl_asn1::Reader::new(&writer.into_vec()).read().ok()
}

/// An object identifier as `cms -print` writes it: OpenSSL's long name and
/// the dotted form, `undefined` for an identifier it has no name for.
fn object(contents: &[u8]) -> String {
    let Some(oid) = oid_of(contents) else {
        return String::from("<INVALID>");
    };
    let long = object_name(&oid).map_or("undefined", |(_, long)| long);
    format!("{long} ({oid})")
}

fn boolean(contents: &[u8]) -> &'static str {
    if contents.first().is_some_and(|&b| b != 0) {
        "TRUE"
    } else {
        "FALSE"
    }
}

/// An INTEGER as `cms -print` writes it: decimal when it fits in 64 bits,
/// else `0x` and its magnitude in hex.
fn integer(contents: &[u8]) -> String {
    let negative = contents.first().is_some_and(|&b| b & 0x80 != 0);
    if contents.len() <= 8 {
        let mut value: i64 = if negative { -1 } else { 0 };
        for &byte in contents {
            value = (value << 8) | i64::from(byte);
        }
        return format!("{value}");
    }
    let magnitude = match contents.split_first() {
        Some((0, rest)) => rest,
        _ => contents,
    };
    let mut out = String::from(if negative { "-0x" } else { "0x" });
    for byte in magnitude {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// A UTCTime or GeneralizedTime as `ASN1_TIME_print` writes it.
fn time(tlv: &Tlv<'_>) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let digits: Vec<u32> = tlv
        .contents
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .map(|&b| u32::from(b - b'0'))
        .collect();
    let pair = |at: usize| {
        digits
            .get(at)
            .zip(digits.get(at + 1))
            .map_or(0, |(a, b)| a * 10 + b)
    };
    let (year, start) = if tlv.number == 23 {
        let yy = pair(0);
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
    } else {
        (pair(0) * 100 + pair(2), 4)
    };
    let field = |n: usize| pair(start + 2 * n);
    let month = usize::try_from(field(0))
        .ok()
        .and_then(|m| m.checked_sub(1))
        .and_then(|m| MONTHS.get(m))
        .copied()
        .unwrap_or("Bad");
    format!(
        "{month} {:2} {:02}:{:02}:{:02} {year} GMT",
        field(1),
        field(2),
        field(3),
        field(4)
    )
}

/// A Name on one line, as `-nameopt` prints it under `flags`.
fn name_text(tlv: &Tlv<'_>, flags: NameFlags, context: NameContext) -> String {
    Name::from_der(&encode_tlv(tlv)).map_or_else(
        |_| String::from("<INVALID>"),
        |name| String::from_utf8_lossy(&name.print(flags, context)).into_owned(),
    )
}

/// The name `asn1parse` gives an element's type.
fn type_name(tlv: &Tlv<'_>) -> String {
    match tlv.class {
        0 => String::from(match tlv.number {
            1 => "BOOLEAN",
            2 => "INTEGER",
            3 => "BIT STRING",
            4 => "OCTET STRING",
            5 => "NULL",
            6 => "OBJECT",
            16 => "SEQUENCE",
            17 => "SET",
            23 => "UTCTIME",
            24 => "GENERALIZEDTIME",
            number => string_type(number).unwrap_or("UNKNOWN"),
        }),
        2 => format!("cont [ {} ]", tlv.number),
        1 => format!("appl [ {} ]", tlv.number),
        _ => format!("priv [ {} ]", tlv.number),
    }
}

/// The names of the string types.
fn string_type(number: u32) -> Option<&'static str> {
    Some(match number {
        12 => "UTF8STRING",
        18 => "NUMERICSTRING",
        19 => "PRINTABLESTRING",
        20 => "T61STRING",
        22 => "IA5STRING",
        26 => "VISIBLESTRING",
        28 => "UNIVERSALSTRING",
        30 => "BMPSTRING",
        _ => return None,
    })
}

/// What `asn1parse` writes after a primitive element's type.
fn parse_value(tlv: &Tlv<'_>) -> String {
    if tlv.class != 0 {
        return String::new();
    }
    match tlv.number {
        6 => {
            let name = oid_of(tlv.contents).map_or_else(String::new, |oid| {
                object_name(&oid).map_or_else(|| format!("{oid}"), |(_, long)| String::from(long))
            });
            format!(":{name}")
        }
        2 => {
            // The magnitude: a positive value's leading zero octet is left
            // out, as 3.5.10 prints 128 (`00 80`) as `80`.
            let magnitude = match tlv.contents {
                [0, rest @ ..] if !rest.is_empty() => rest,
                all => all,
            };
            let mut out = String::from(":");
            for byte in magnitude {
                let _ = write!(out, "{byte:02X}");
            }
            out
        }
        4 => {
            let printable =
                !tlv.contents.is_empty() && tlv.contents.iter().all(|&b| (0x20..0x7f).contains(&b));
            if printable {
                format!(":{}", String::from_utf8_lossy(tlv.contents))
            } else {
                let mut out = String::from("[HEX DUMP]:");
                for byte in tlv.contents {
                    let _ = write!(out, "{byte:02X}");
                }
                out
            }
        }
        1 => format!(":{}", tlv.contents.first().copied().unwrap_or_default()),
        5 => String::new(),
        _ => format!(":{}", String::from_utf8_lossy(tlv.contents)),
    }
}
