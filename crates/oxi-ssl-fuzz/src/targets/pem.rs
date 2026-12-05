//! PEM decoding.

use super::{Outcome, combine, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    let first = oxi_ssl_pem::decode(input);
    let Ok(blocks) = oxi_ssl_pem::decode_all(input) else {
        return Outcome::Rejected;
    };
    if let (Ok(first), Some(block)) = (&first, blocks.first())
        && (first.label != block.label || first.contents != block.contents)
    {
        return Outcome::Mismatch("decode and decode_all disagree on the first block".into());
    }
    combine(blocks.iter().map(|block| {
        let text = oxi_ssl_pem::encode(&block.label, &block.contents);
        match oxi_ssl_pem::decode(text.as_bytes()) {
            Ok(again) if again.label == block.label => {
                round_trip("PEM contents", &block.contents, &again.contents)
            }
            Ok(_) => Outcome::Mismatch("encode changed the label".into()),
            Err(error) => Outcome::Mismatch(format!("encode wrote text decode refuses: {error}")),
        }
    }))
}
