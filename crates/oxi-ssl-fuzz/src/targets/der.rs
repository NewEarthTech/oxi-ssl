//! The DER reader, walked generically: every element through the typed
//! read for its tag, every SET also through `read_set_of`, and the
//! contents of every OCTET STRING and BIT STRING also as encapsulated DER.

use oxi_ssl_asn1::{
    BitString, GeneralizedTime, Ia5String, Integer, Null, ObjectIdentifier, OctetString,
    PrintableString, Reader, Tag, UtcTime, Utf8String, Writer,
};

use super::{Outcome, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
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
            if tag == Tag::SET {
                let _ = reader.clone().read_set_of();
            }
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
            Tag::BIT_STRING => {
                let bits: BitString = reader.read()?;
                if bits.unused_bits() == 0 {
                    walk_encapsulated(reader, bits.as_bytes());
                }
                writer.write(&bits);
            }
            Tag::OCTET_STRING => {
                let octets: OctetString = reader.read()?;
                walk_encapsulated(reader, octets.as_bytes());
                writer.write(&octets);
            }
            Tag::NULL => writer.write(&reader.read::<Null>()?),
            Tag::OBJECT_IDENTIFIER => {
                let oid: ObjectIdentifier = reader.read()?;
                let again = oid.to_string().parse::<ObjectIdentifier>();
                assert_eq!(
                    again.as_ref(),
                    Ok(&oid),
                    "an identifier prints as text that reads otherwise"
                );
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

/// Reads `bytes` as DER one level below `reader`, as an X.509 extension
/// or a PKCS#8 key reads what an OCTET STRING holds. Most contents are not
/// DER, so the result is not checked.
fn walk_encapsulated(reader: &Reader<'_>, bytes: &[u8]) {
    if let Ok(mut inner) = reader.encapsulated(bytes) {
        let _ = copy_elements(&mut inner, &mut Writer::new());
    }
}
