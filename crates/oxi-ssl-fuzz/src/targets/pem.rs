//! PEM decoding: the block walk of `decode` and `decode_all`, and the
//! label-first read of `decode_labeled`.

use super::{Outcome, combine, round_trip};

/// Labels read with `decode_labeled` on every input, as the key and
/// certificate readers do.
const LABELS: [&str; 3] = ["PRIVATE KEY", "PUBLIC KEY", "CERTIFICATE"];

pub(crate) fn run(input: &[u8]) -> Outcome {
    for label in LABELS {
        let _ = oxi_ssl_pem::decode_labeled(input, label);
    }
    let first = oxi_ssl_pem::decode(input);
    let Ok(blocks) = oxi_ssl_pem::decode_all(input) else {
        return Outcome::Rejected;
    };
    if let (Ok(first), Some(block)) = (&first, blocks.first())
        && (first.label() != block.label() || first.contents() != block.contents())
    {
        return Outcome::Mismatch("decode and decode_all disagree on the first block".into());
    }
    let written_back = blocks.iter().map(|block| {
        let text = oxi_ssl_pem::encode(block.label(), block.contents());
        match oxi_ssl_pem::decode(text.as_bytes()) {
            Ok(again) if again.label() == block.label() => {
                round_trip("PEM contents", block.contents(), again.contents())
            }
            Ok(_) => Outcome::Mismatch("encode changed the label".into()),
            Err(error) => Outcome::Mismatch(format!("encode wrote text decode refuses: {error}")),
        }
    });
    let labeled = blocks.iter().map(|block| {
        let expected = blocks
            .iter()
            .find(|other| other.label() == block.label())
            .map_or(&[][..], |other| other.contents());
        match oxi_ssl_pem::decode_labeled(input, block.label()) {
            Ok(found) => round_trip("decode_labeled", expected, found.contents()),
            Err(error) => Outcome::Mismatch(format!(
                "decode_labeled refuses a label decode_all read: {error}"
            )),
        }
    });
    combine(written_back.chain(labeled).collect::<Vec<_>>())
}
