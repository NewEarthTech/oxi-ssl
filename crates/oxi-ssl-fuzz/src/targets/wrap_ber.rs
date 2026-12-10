//! `EncryptedPrivateKeyInfo::ber_to_der`, which reads OpenSSL's key wrap
//! parameters where plain BER refuses them, against plain `ber_to_der` and
//! against a walk of its own.
//!
//! The input is the BER. Where plain BER reads it, the wrap reader must
//! give the same DER. Where only the wrap reader does, the walk below must
//! find a wrap's encryptionScheme holding OpenSSL's four bytes, and the
//! reader's output must be plain BER of the input with those bytes read as
//! an OCTET STRING of two zero bytes: DER that rewrites to itself, whose
//! PBES2 parameters read as the input's do.

use oxi_ssl_asn1::{Reader, Tag, ber_to_der};
use oxi_ssl_pkcs::{AlgorithmIdentifier, EncryptedPrivateKeyInfo, Pbes2Parameters};

use super::Outcome;

const MAX: usize = 1 << 16;
/// OpenSSL's parameters for a key wrap, and what the reader reads them as.
const OPENSSL: [u8; 4] = [0x3f, 0x80, 0x00, 0x00];
const READ: [u8; 4] = [0x04, 0x02, 0x00, 0x00];
/// The DER of an identifier under AES's arc, 2.16.840.1.101.3.4.1, but its
/// last arc, and the last arcs of the six key wraps: KW and KWP for each
/// key size.
const AES_ARC: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01];
const WRAP_ARCS: [u8; 6] = [5, 25, 45, 8, 28, 48];

/// The PBES2 parameters `der` holds, when it is an EncryptedPrivateKeyInfo.
fn parameters(der: &[u8]) -> Option<Result<Pbes2Parameters, String>> {
    let info = EncryptedPrivateKeyInfo::from_der(der).ok()?;
    Some(info.parameters().map_err(|error| format!("{error:?}")))
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let plain = ber_to_der(input, &[], MAX);
    let read = EncryptedPrivateKeyInfo::ber_to_der(input, MAX);
    let out = match (&plain, read) {
        (Ok(plain), Ok(read)) if plain.as_slice() == read.as_slice() => {
            return Outcome::Accepted;
        }
        (Ok(_), Ok(_)) => return Outcome::Mismatch("the wrap reader differs from BER".into()),
        (Ok(_), Err(error)) => {
            return Outcome::Mismatch(format!("the wrap reader refuses what BER reads: {error}"));
        }
        (Err(_), Err(_)) => return Outcome::Rejected,
        (Err(_), Ok(read)) => read,
    };
    let mut found = Vec::new();
    if walk(Reader::new(input), input.as_ptr().addr(), &mut found).is_err() || found.is_empty() {
        return Outcome::Mismatch("the wrap reader read what the walk finds no wrap in".into());
    }
    let mut patched = input.to_vec();
    for at in found {
        patched[at..at + OPENSSL.len()].copy_from_slice(&READ);
    }
    match ber_to_der(&patched, &[], MAX) {
        Ok(expected) if expected.as_slice() == out.as_slice() => {}
        Ok(_) => return Outcome::Mismatch("the wrap reader differs from the walk's".into()),
        Err(error) => return Outcome::Mismatch(format!("BER refuses the walk's: {error}")),
    }
    match ber_to_der(&out, &[], MAX) {
        Ok(again) if again.as_slice() == out.as_slice() => {}
        _ => return Outcome::Mismatch("the wrap reader's DER does not rewrite to itself".into()),
    }
    match (parameters(input), parameters(&out)) {
        (Some(Ok(theirs)), Some(Ok(ours))) if theirs != ours => {
            Outcome::Mismatch("the parameters differ from the input's".into())
        }
        (Some(Ok(_)), Some(Err(error))) => Outcome::Mismatch(format!(
            "the input's parameters read, the output's do not: {error}"
        )),
        (Some(Err(error)), Some(Ok(_))) => Outcome::Mismatch(format!(
            "the output's parameters read, the input's do not: {error}"
        )),
        (None, Some(Ok(_))) => {
            Outcome::Mismatch("the output is an EncryptedPrivateKeyInfo, the input not".into())
        }
        _ => {
            let _ = AlgorithmIdentifier::decode(&mut Reader::new(&out));
            Outcome::Accepted
        }
    }
}

/// Pushes the offset of OpenSSL's bytes in each SEQUENCE among `reader`'s
/// elements, constructed ones walked into, whose contents are a key wrap's
/// identifier and those bytes and nothing else.
fn walk(
    mut reader: Reader<'_>,
    base: usize,
    found: &mut Vec<usize>,
) -> Result<(), oxi_ssl_asn1::Error> {
    while !reader.is_empty() {
        let element = reader.clone().read_element()?;
        let contents = element.contents();
        let tag = element.tag();
        let identifier = AES_ARC.len() + 1;
        if tag == Tag::SEQUENCE
            && contents.len() == identifier + OPENSSL.len()
            && contents[..AES_ARC.len()] == AES_ARC
            && WRAP_ARCS.contains(&contents[AES_ARC.len()])
            && contents[identifier..] == OPENSSL
        {
            found.push(contents.as_ptr().addr() - base + identifier);
            reader.read_element()?;
        } else if tag.is_constructed() {
            walk(reader.read_constructed(tag)?, base, found)?;
        } else {
            reader.read_element()?;
        }
    }
    Ok(())
}
