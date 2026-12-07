//! The text `openssl ocsp -req_text` and `-resp_text` 4.1.1 print, up to
//! the certificates: the command prints each certificate after it, as
//! `x509 -text` does, followed by its PEM.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{DateTime, ObjectIdentifier, Reader};
use oxi_ssl_x509::name::object_name;
use oxi_ssl_x509::{
    CrlReason, Extension, ExtensionValue, GeneralName, NameContext, NameFlags, SignatureAlgorithm,
};

use crate::{
    BasicResponse, CertId, CertStatus, OcspRequest, OcspResponse, ResponderId, ResponseBytes,
    RevocationReason, SingleResponse, oid,
};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn date(time: DateTime) -> String {
    let month = MONTHS
        .get(usize::from(time.month().clamp(1, 12)) - 1)
        .copied()
        .unwrap_or_default();
    format!(
        "{month} {:2} {:02}:{:02}:{:02} {} GMT",
        time.day(),
        time.hour(),
        time.minute(),
        time.second(),
        time.year()
    )
}

/// Octets as uppercase hex, a backslash and a newline after every 35, as
/// OpenSSL prints an OCTET STRING or INTEGER.
fn upper_hex(out: &mut String, bytes: &[u8]) {
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 && index % 35 == 0 {
            out.push_str("\\\n");
        }
        out.push_str(&format!("{byte:02X}"));
    }
}

/// An INTEGER's contents as OpenSSL prints a serial number in a CertID:
/// its magnitude in uppercase hex, `-` first when negative.
fn integer(out: &mut String, contents: &[u8]) {
    let negative = contents.first().is_some_and(|top| top & 0x80 != 0);
    let mut magnitude: Vec<u8> = contents.to_vec();
    if negative {
        for byte in &mut magnitude {
            *byte = !*byte;
        }
        for byte in magnitude.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        out.push('-');
    }
    let start = magnitude
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(magnitude.len().saturating_sub(1));
    upper_hex(out, magnitude.get(start..).unwrap_or_default());
}

/// A hex dump of a signature: lowercase pairs joined by `:`, 24 to a line
/// indented by `width`, every line but the last ending in `:`.
fn dump(out: &mut String, bytes: &[u8], width: usize) {
    let lines = bytes.chunks(24).count();
    for (index, line) in bytes.chunks(24).enumerate() {
        out.push_str(&" ".repeat(width));
        let pairs: Vec<String> = line.iter().map(|byte| format!("{byte:02x}")).collect();
        out.push_str(&pairs.join(":"));
        if index + 1 < lines {
            out.push(':');
        }
        out.push('\n');
    }
}

fn long_name(oid: &ObjectIdentifier) -> String {
    object_name(oid).map_or_else(|| format!("{oid}"), |(_, long)| long.into())
}

fn cert_id(out: &mut String, id: &CertId, indent: usize) {
    let pad = " ".repeat(indent);
    out.push_str(&format!("{pad}Certificate ID:\n"));
    let hash = oid::digest_name(id.hash_algorithm())
        .map_or_else(|| long_name(id.hash_algorithm()), String::from);
    out.push_str(&format!(
        "{pad}  Hash Algorithm: {hash}\n{pad}  Issuer Name Hash: "
    ));
    upper_hex(out, id.issuer_name_hash());
    out.push_str(&format!("\n{pad}  Issuer Key Hash: "));
    upper_hex(out, id.issuer_key_hash());
    out.push_str(&format!("\n{pad}  Serial Number: "));
    integer(out, id.serial_number());
    out.push('\n');
}

fn reason_name(reason: CrlReason) -> &'static str {
    match reason {
        CrlReason::Unspecified => "unspecified",
        CrlReason::KeyCompromise => "keyCompromise",
        CrlReason::CaCompromise => "cACompromise",
        CrlReason::AffiliationChanged => "affiliationChanged",
        CrlReason::Superseded => "superseded",
        CrlReason::CessationOfOperation => "cessationOfOperation",
        CrlReason::CertificateHold => "certificateHold",
        CrlReason::RemoveFromCrl => "removeFromCRL",
        CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
        CrlReason::AaCompromise => "aACompromise",
    }
}

/// One extension's value, as its OpenSSL printer writes it at `indent`.
fn extension_value(out: &mut String, extension: &Extension, indent: usize) {
    let pad = " ".repeat(indent);
    let value = extension.value();
    if *extension.oid() == oid::NONCE {
        out.push_str(&pad);
        upper_hex(out, value);
        out.push('\n');
        return;
    }
    if *extension.oid() == oid::INVALIDITY_DATE || *extension.oid() == oid::ARCHIVE_CUTOFF {
        let mut reader = Reader::new(value);
        if let Ok(time) = reader.read::<oxi_ssl_asn1::GeneralizedTime>()
            && reader.finish().is_ok()
        {
            out.push_str(&format!("{pad}{}\n", date(time.date_time())));
            return;
        }
    }
    if *extension.oid() == <CrlReason as ExtensionValue>::OID
        && let Ok(reason) = extension.decode_value::<CrlReason>()
    {
        out.push_str(&format!("{pad}{}\n", reason_name(reason)));
        return;
    }
    out.push_str(&pad);
    for byte in value {
        out.push(if (0x20..0x7f).contains(byte) || *byte == b'\n' {
            char::from(*byte)
        } else {
            '.'
        });
    }
    out.push('\n');
}

fn extensions(out: &mut String, title: &str, list: &[Extension], indent: usize) {
    if list.is_empty() {
        return;
    }
    let pad = " ".repeat(indent);
    out.push_str(&format!("{pad}{title}:\n"));
    for extension in list {
        out.push_str(&format!("{pad}    {}: ", long_name(extension.oid())));
        if extension.critical() {
            out.push_str("critical");
        }
        out.push('\n');
        extension_value(out, extension, indent + 8);
    }
}

fn signature(out: &mut String, algorithm: &SignatureAlgorithm, value: &[u8]) {
    let name = match algorithm {
        SignatureAlgorithm::RsaPss(_) => String::from("rsassaPss"),
        _ => algorithm
            .algorithm()
            .map_or_else(|| long_name(algorithm.oid()), |known| known.name().into()),
    };
    out.push_str(&format!(
        "    Signature Algorithm: {name}\n    Signature Value:"
    ));
    if let SignatureAlgorithm::RsaPss(parameters) = algorithm {
        out.push_str("        \n");
        let digest = |digest| {
            crate::oid::digest_oid(digest)
                .and_then(|oid| crate::oid::digest_name(&oid))
                .unwrap_or("UNDEF")
        };
        let default = |is_default: bool| if is_default { " (default)" } else { "" };
        let sha1 = oxi_ssl_hash::Algorithm::Sha1;
        out.push_str(&format!(
            "        Hash Algorithm: {}{}\n        Mask Algorithm: mgf1 with {}{}\n         Salt Length: 0x{:02X}{}\n        Trailer Field: 0x01 (default)\n",
            digest(parameters.digest),
            default(parameters.digest == sha1),
            digest(parameters.mgf1_digest),
            default(parameters.mgf1_digest == sha1),
            parameters.salt_length,
            default(parameters.salt_length == 20),
        ));
    } else {
        out.push('\n');
    }
    dump(out, value, 8);
}

fn general_name(name: &GeneralName) -> String {
    match name {
        GeneralName::DirectoryName(name) => format!(
            "DirName:{}",
            String::from_utf8_lossy(&name.print(NameFlags::ONELINE, NameContext::Indented(0)))
        ),
        GeneralName::DnsName(text) => format!("DNS:{text}"),
        GeneralName::Rfc822Name(text) => format!("email:{text}"),
        GeneralName::Uri(text) => format!("URI:{text}"),
        GeneralName::RegisteredId(oid) => format!("Registered ID:{}", long_name(oid)),
        GeneralName::IpAddress(octets) => format!("IP Address:{}", ip(octets)),
        GeneralName::OtherName { .. } => String::from("othername:<unsupported>"),
        GeneralName::X400Address(_) => String::from("X400Name:<unsupported>"),
        GeneralName::EdiPartyName(_) => String::from("EdiPartyName:<unsupported>"),
    }
}

fn ip(octets: &[u8]) -> String {
    match octets {
        [a, b, c, d] => format!("{a}.{b}.{c}.{d}"),
        _ => {
            let groups: Vec<String> = octets
                .chunks(2)
                .map(|pair| {
                    format!(
                        "{:X}",
                        u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])
                    )
                })
                .collect();
            groups.join(":")
        }
    }
}

/// The `-req_text` form of a request, up to its certificates.
pub fn print_request(request: &OcspRequest) -> Vec<u8> {
    let mut out = String::from("OCSP Request Data:\n");
    let version = request.version().unwrap_or(0);
    out.push_str(&format!("    Version: {} (0x{version:x})\n", version + 1));
    if let Some(name) = request.requestor_name() {
        out.push_str(&format!("    Requestor Name: {}\n", general_name(name)));
    }
    out.push_str("    Requestor List:\n");
    for single in request.requests() {
        cert_id(&mut out, single.cert_id(), 8);
        extensions(
            &mut out,
            "Request Single Extensions",
            single.extensions(),
            8,
        );
    }
    extensions(&mut out, "Request Extensions", request.extensions(), 4);
    if let Some(signed) = request.signature() {
        signature(&mut out, signed.algorithm(), signed.value());
    }
    out.into_bytes()
}

fn single_response(out: &mut String, single: &SingleResponse) {
    cert_id(out, single.cert_id(), 4);
    match single.cert_status() {
        CertStatus::Good => out.push_str("    Cert Status: good\n"),
        CertStatus::Unknown => out.push_str("    Cert Status: unknown\n"),
        CertStatus::Revoked { time, reason } => {
            out.push_str(&format!(
                "    Cert Status: revoked\n    Revocation Time: {}\n",
                date(*time)
            ));
            if let Some(reason) = reason {
                let name = match reason {
                    RevocationReason::Named(reason) => reason_name(*reason),
                    RevocationReason::Unnamed(_) => "(UNKNOWN)",
                };
                out.push_str(&format!(
                    "    Revocation Reason: {name} (0x{:x})\n",
                    reason.code()
                ));
            }
        }
    }
    out.push_str(&format!(
        "    This Update: {}\n",
        date(single.this_update())
    ));
    if let Some(next) = single.next_update() {
        out.push_str(&format!("    Next Update: {}\n", date(next)));
    }
    extensions(out, "Response Single Extensions", single.extensions(), 8);
    out.push('\n');
}

fn basic(out: &mut String, basic: &BasicResponse) {
    let version = basic.version().unwrap_or(0);
    out.push_str(&format!("    Version: {} (0x{version:x})\n", version + 1));
    out.push_str("    Responder Id: ");
    match basic.responder_id() {
        ResponderId::ByName(name) => out.push_str(&String::from_utf8_lossy(
            &name.print(NameFlags::ONELINE, NameContext::Indented(0)),
        )),
        ResponderId::ByKey(hash) => upper_hex(out, hash),
    }
    out.push_str(&format!(
        "\n    Produced At: {}\n    Responses:\n",
        date(basic.produced_at())
    ));
    for single in basic.responses() {
        single_response(out, single);
    }
    extensions(out, "Response Extensions", basic.extensions(), 4);
    signature(out, basic.signature_algorithm(), basic.signature());
}

/// The `-resp_text` form of a response, up to its certificates.
pub fn print_response(response: &OcspResponse) -> Vec<u8> {
    let status = response.status();
    let mut out = format!(
        "OCSP Response Data:\n    OCSP Response Status: {} (0x{:x})\n",
        status.name(),
        status.code()
    );
    match response.response_bytes() {
        None => {}
        Some(ResponseBytes::Basic(body)) => {
            out.push_str("    Response Type: Basic OCSP Response\n");
            basic(&mut out, body);
        }
        Some(ResponseBytes::Other { response_type, .. }) => {
            out.push_str(&format!(
                "    Response Type: {}\n    (unknown response type)\n",
                long_name(response_type)
            ));
        }
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::integer;

    #[test]
    fn serial_numbers_print_their_magnitude() {
        let text = |contents: &[u8]| {
            let mut out = String::new();
            integer(&mut out, contents);
            out
        };
        assert_eq!(text(&[0x10]), "10");
        assert_eq!(text(&[0x00, 0x80]), "80");
        assert_eq!(text(&[0x00]), "00");
        assert_eq!(text(&[0xff]), "-01");
        assert_eq!(text(&[0x80]), "-80");
    }
}
