//! BER rewritten as DER by `ber_to_der`.
//!
//! The first input byte sets the call: its low three bits pick `max_len`
//! and the next two pick the IMPLICIT hints. The rest is the BER.

use oxi_ssl_asn1::{Reader, Tag, Writer, ber_to_der};

use super::{Outcome, round_trip};

const MAX_LENS: [usize; 8] = [0, 1, 16, 128, 1024, 1 << 12, 1 << 16, 1 << 20];

const HINTS: [&[(u32, Tag)]; 4] = [
    &[],
    &[(1, Tag::BIT_STRING)],
    &[(0, Tag::OCTET_STRING)],
    &[(0, Tag::OCTET_STRING), (1, Tag::BIT_STRING)],
];

/// The output is no longer than `max_len`, is DER that the `Reader`
/// accepts with every SET in SET OF order, writes back to itself, and
/// rewrites to itself.
pub(crate) fn run(input: &[u8]) -> Outcome {
    let Some((&control, ber)) = input.split_first() else {
        return Outcome::Rejected;
    };
    let max_len = MAX_LENS[usize::from(control & 7)];
    let implicit = HINTS[usize::from(control >> 3 & 3)];
    let Ok(der) = ber_to_der(ber, implicit, max_len) else {
        return Outcome::Rejected;
    };
    if der.len() > max_len {
        return Outcome::Mismatch(format!(
            "ber_to_der wrote {} bytes under max_len {max_len}",
            der.len()
        ));
    }
    let mut reader = Reader::new(&der);
    let mut writer = Writer::new();
    if let Err(error) = copy(&mut reader, &mut writer).and_then(|()| reader.finish()) {
        return Outcome::Mismatch(format!("ber_to_der wrote DER the Reader refuses: {error}"));
    }
    match round_trip("ber_to_der output", &der, &writer.into_vec()) {
        Outcome::Accepted => match ber_to_der(&der, implicit, max_len) {
            Ok(again) => round_trip("ber_to_der of DER", &der, &again),
            Err(error) => Outcome::Mismatch(format!("ber_to_der refuses its own DER: {error}")),
        },
        mismatch => mismatch,
    }
}

/// Copies every element through the reader's structural checks, and reads
/// every SET as a SET OF.
fn copy(reader: &mut Reader<'_>, writer: &mut Writer) -> Result<(), oxi_ssl_asn1::Error> {
    while let Some(tag) = reader.peek_tag()? {
        if tag.is_constructed() {
            if tag == Tag::SET {
                reader.clone().read_set_of()?;
            }
            let mut inner = reader.read_constructed(tag)?;
            writer.constructed(tag, |w| copy(&mut inner, w))?;
        } else {
            let element = reader.read_element()?;
            writer.element(element.tag(), element.contents());
        }
    }
    Ok(())
}
