//! The text `pkcs12` prints about a file: its bags' attributes, and with
//! `-info` its MAC and the schemes its parts are encrypted with, each in
//! the oracle's words (`docs/research/cli-pkcs12.md`, "Printing").

use oxi_ssl::asn1::{Class, Element, ObjectIdentifier, OctetString, Reader, Tag};
use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::pkcs12::{Attributes, MacAlgorithm, MacData};
use oxi_ssl::x509::name::object_name;

/// The universal tags whose values print as text or hex; every other
/// value prints as `<Unsupported tag N>`.
const BMP_STRING: u32 = 30;
const UTF8_STRING: u32 = 12;

/// The tag number the oracle names an unsupported value by: a universal
/// tag's number, and -3 for every other class.
const OTHER_CLASS: i64 = -3;

/// `id-PBES2` and `id-PBKDF2` (RFC 8018, appendix A).
const PBES2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13");
const PBKDF2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.12");
/// `id-scrypt` (RFC 7914, section 7).
const SCRYPT: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.4.1.11591.4.11");
/// PBKDF2's default PRF, `hmacWithSHA1`.
const HMAC_SHA1: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.2.7");

/// The long names the oracle prints the MAC's digests by.
const DIGEST_NAMES: [(Algorithm, &str); 15] = [
    (Algorithm::Sha1, "sha1"),
    (Algorithm::Sha224, "sha224"),
    (Algorithm::Sha256, "sha256"),
    (Algorithm::Sha384, "sha384"),
    (Algorithm::Sha512, "sha512"),
    (Algorithm::Sha512_224, "sha512-224"),
    (Algorithm::Sha512_256, "sha512-256"),
    (Algorithm::Sha3_224, "sha3-224"),
    (Algorithm::Sha3_256, "sha3-256"),
    (Algorithm::Sha3_384, "sha3-384"),
    (Algorithm::Sha3_512, "sha3-512"),
    (Algorithm::Md5, "md5"),
    (Algorithm::Ripemd160, "ripemd160"),
    (Algorithm::Blake2b512, "blake2b512"),
    (Algorithm::Blake2s256, "blake2s256"),
];

/// One attribute: its type and values, in the order the file holds them.
pub struct Attribute<'a> {
    pub oid: ObjectIdentifier,
    pub values: Vec<Element<'a>>,
}

/// A bag's attributes.
pub fn bag_attributes(attributes: &Attributes) -> Vec<Attribute<'_>> {
    attributes
        .iter()
        .map(|attribute| Attribute {
            values: attribute.values().collect(),
            oid: attribute.oid,
        })
        .collect()
}

/// The attributes of a PrivateKeyInfo: the contents of its `[0]`, a SET
/// OF Attribute, read as far as they read.
pub fn key_attributes(contents: Option<&[u8]>) -> Vec<Attribute<'_>> {
    let mut out = Vec::new();
    let mut reader = Reader::new(contents.unwrap_or_default());
    while let Ok(mut attribute) = reader.read_sequence() {
        let Ok(oid) = attribute.read::<ObjectIdentifier>() else {
            break;
        };
        let Ok(mut set) = attribute.read_set() else {
            break;
        };
        let mut values = Vec::new();
        while let Ok(value) = set.read_element() {
            values.push(value);
        }
        out.push(Attribute { oid, values });
    }
    out
}

/// Attributes under `header`, as the oracle prints them: `HEADER:
/// <No Attributes>`, or the header, then each attribute's long name or
/// dotted identifier four spaces in, then its values one to a line, or
/// `<No Values>`.
pub fn attributes(out: &mut Vec<u8>, header: &str, attributes: &[Attribute<'_>]) {
    out.extend_from_slice(header.as_bytes());
    if attributes.is_empty() {
        out.extend_from_slice(b": <No Attributes>\n");
        return;
    }
    out.push(b'\n');
    for attribute in attributes {
        out.extend_from_slice(b"    ");
        out.extend_from_slice(long_name(&attribute.oid).as_bytes());
        out.extend_from_slice(b": ");
        if attribute.values.is_empty() {
            out.extend_from_slice(b"<No Values>\n");
        }
        for value in &attribute.values {
            out.extend(value_text(value));
            out.push(b'\n');
        }
    }
}

/// One value as the oracle prints an attribute's or a secret bag's: a
/// BMPString as the low byte of each character, a UTF8String as its
/// bytes, each up to the first NUL; an OCTET STRING or BIT STRING as hex
/// octets, each followed by a space, a BIT STRING's unused bits cleared;
/// an OBJECT IDENTIFIER as its long name, or `undefined`, then the dotted
/// form in parentheses; anything else as `<Unsupported tag N>`.
pub fn value_text(value: &Element<'_>) -> Vec<u8> {
    let tag = value.tag();
    let contents = value.contents();
    if tag.class() != Class::Universal {
        return format!("<Unsupported tag {OTHER_CLASS}>").into_bytes();
    }
    match tag.number() {
        BMP_STRING if !tag.is_constructed() => contents
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[_, low]| *low)
            .take_while(|&byte| byte != 0)
            .collect(),
        UTF8_STRING if !tag.is_constructed() => contents
            .iter()
            .copied()
            .take_while(|&byte| byte != 0)
            .collect(),
        _ if tag == Tag::OCTET_STRING => hex(contents),
        _ if tag == Tag::BIT_STRING => match contents.split_first() {
            Some((&unused, bits)) => {
                let mut bits = bits.to_vec();
                if let Some(last) = bits.last_mut() {
                    *last &= 0xffu8.checked_shl(u32::from(unused)).unwrap_or(0);
                }
                hex(&bits)
            }
            None => Vec::new(),
        },
        _ if tag == Tag::OBJECT_IDENTIFIER => {
            match oxi_ssl::asn1::Reader::new(&element_der(value)).read::<ObjectIdentifier>() {
                Ok(oid) => {
                    let name = object_name(&oid).map_or("undefined", |(_, long)| long);
                    format!("{name} ({oid})").into_bytes()
                }
                Err(_) => b"<Unsupported tag 6>".to_vec(),
            }
        }
        number => format!("<Unsupported tag {number}>").into_bytes(),
    }
}

/// The DER of a value read as an element: its identifier, length and
/// contents, so it can be read again as a typed value.
fn element_der(value: &Element<'_>) -> Vec<u8> {
    let mut writer = oxi_ssl::asn1::Writer::new();
    writer.element(value.tag(), value.contents());
    writer.into_vec()
}

/// Octets as the oracle's attribute dump writes them: two upper-case hex
/// digits and a space each.
fn hex(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|byte| format!("{byte:02X} ").into_bytes())
        .collect()
}

/// An object identifier by its long name, else dotted.
pub fn long_name(oid: &ObjectIdentifier) -> String {
    object_name(oid).map_or_else(|| oid.to_string(), |(_, long)| long.to_string())
}

/// An object identifier by its short name, else dotted.
fn short_name(oid: &ObjectIdentifier) -> String {
    object_name(oid).map_or_else(|| oid.to_string(), |(short, _)| short.to_string())
}

/// What `-info` says of a MAC, each line ending in a newline.
pub fn mac(mac: &MacData) -> String {
    let parameters = &mac.parameters;
    let name = match &parameters.algorithm {
        MacAlgorithm::Pbmac1(pbmac1) => {
            return format!(
                "MAC: PBMAC1 using PBKDF2, Iteration {}\nKey length: {}, Salt length: {}\nPBKDF2 PRF: {}\n",
                pbmac1.iterations,
                pbmac1.key_len,
                pbmac1.salt.len(),
                short_name(&pbmac1.prf.oid()),
            );
        }
        MacAlgorithm::Hmac(digest) => DIGEST_NAMES
            .iter()
            .find(|(known, _)| known == digest)
            .map_or_else(
                || digest.name().to_lowercase(),
                |(_, name)| (*name).to_string(),
            ),
        _ => String::new(),
    };
    format!(
        "MAC: {name}, Iteration {}\nMAC length: {}, salt length: {}\n",
        parameters.iterations,
        mac.mac.len(),
        parameters.salt.len(),
    )
}

/// What `-info` says of an encryption scheme, from the DER of its
/// AlgorithmIdentifier: for PBES2 with PBKDF2 `PBES2, PBKDF2, CIPHER,
/// Iteration N, PRF NAME`, the cipher and PRF by short name; for PBES2 with
/// scrypt `PBES2, scrypt, CIPHER, Salt length: S, Cost(N): N, Block
/// size(r): R, Parallelism(p): P`; for any other scheme its long name and
/// `Iteration N`. The scheme need not be one oxi-ssl decrypts.
pub fn scheme(algorithm: &[u8]) -> String {
    let mut reader = Reader::new(algorithm);
    let Ok(mut fields) = reader.read_sequence() else {
        return String::new();
    };
    let Ok(oid) = fields.read::<ObjectIdentifier>() else {
        return String::new();
    };
    if oid == PBES2 {
        return pbes2(&mut fields).unwrap_or_else(|| "PBES2".to_string());
    }
    let iterations = fields.read_sequence().ok().and_then(|mut parameters| {
        parameters.read_element().ok()?;
        parameters.read::<u64>().ok()
    });
    match iterations {
        Some(count) => format!("{}, Iteration {count}", long_name(&oid)),
        None => long_name(&oid),
    }
}

fn pbes2(fields: &mut Reader<'_>) -> Option<String> {
    let mut parameters = fields.read_sequence().ok()?;
    let mut kdf = parameters.read_sequence().ok()?;
    let kdf_oid = kdf.read::<ObjectIdentifier>().ok()?;
    let mut cipher = parameters.read_sequence().ok()?;
    let cipher = short_name(&cipher.read::<ObjectIdentifier>().ok()?);
    if kdf_oid == SCRYPT {
        let mut kdf = kdf.read_sequence().ok()?;
        let salt = kdf.read::<OctetString>().ok()?.as_bytes().len();
        let n = kdf.read::<u64>().ok()?;
        let r = kdf.read::<u64>().ok()?;
        let p = kdf.read::<u64>().ok()?;
        return Some(format!(
            "PBES2, {}, {cipher}, Salt length: {salt}, Cost(N): {n}, Block size(r): {r}, \
             Parallelism(p): {p}",
            long_name(&kdf_oid)
        ));
    }
    if kdf_oid != PBKDF2 {
        return Some(format!("PBES2, {}, {cipher}", short_name(&kdf_oid)));
    }
    let mut kdf = kdf.read_sequence().ok()?;
    kdf.read_element().ok()?;
    let iterations = kdf.read::<u64>().ok()?;
    if kdf.peek_tag().ok()? == Some(Tag::INTEGER) {
        kdf.read_element().ok()?;
    }
    let prf = match kdf.read_sequence() {
        Ok(mut prf) => prf.read::<ObjectIdentifier>().ok()?,
        Err(_) => HMAC_SHA1,
    };
    Some(format!(
        "PBES2, PBKDF2, {cipher}, Iteration {iterations}, PRF {}",
        short_name(&prf)
    ))
}

/// What `-info` says of a shrouded key's scheme, from the DER of its
/// EncryptedPrivateKeyInfo.
pub fn shrouded_scheme(encrypted_key: &[u8]) -> String {
    let mut reader = Reader::new(encrypted_key);
    let algorithm = reader
        .read_sequence()
        .ok()
        .and_then(|mut fields| fields.read_element().ok())
        .map(|element| element_der(&element));
    algorithm.map(|der| scheme(&der)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use oxi_ssl::asn1::Reader;

    use super::{hex, value_text};

    fn text(der: &[u8]) -> String {
        let element = Reader::new(der).read_element().expect("an element");
        String::from_utf8_lossy(&value_text(&element)).into_owned()
    }

    #[test]
    fn values_print_as_the_oracle_prints_them() {
        assert_eq!(text(&[0x1e, 0x04, 0x00, 0x61, 0x20, 0x13]), "a\u{13}");
        assert_eq!(text(&[0x1e, 0x06, 0x00, 0x61, 0x01, 0x00, 0x00, 0x62]), "a");
        assert_eq!(text(&[0x0c, 0x03, 0x61, 0x00, 0x62]), "a");
        assert_eq!(text(&[0x04, 0x02, 0x00, 0xab]), "00 AB ");
        assert_eq!(text(&[0x03, 0x02, 0x04, 0x1f]), "10 ");
        assert_eq!(text(&[0x03, 0x03, 0x00, 0xa0, 0x00]), "A0 00 ");
        assert_eq!(
            text(&[0x06, 0x03, 0x55, 0x1d, 0x25]),
            "X509v3 Extended Key Usage (2.5.29.37)"
        );
        assert_eq!(text(&[0x06, 0x02, 0x2a, 0x03]), "undefined (1.2.3)");
        assert_eq!(text(&[0x02, 0x01, 0x05]), "<Unsupported tag 2>");
        assert_eq!(text(&[0x80, 0x01, 0x05]), "<Unsupported tag -3>");
        assert_eq!(text(&[0x30, 0x00]), "<Unsupported tag 16>");
    }

    #[test]
    fn hex_octets_end_in_a_space() {
        assert_eq!(hex(&[0x0f, 0xa0]), b"0F A0 ");
    }
}
