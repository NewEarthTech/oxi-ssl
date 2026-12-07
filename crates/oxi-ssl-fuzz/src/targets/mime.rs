//! S/MIME as `cms` and `smime` read it (oxi-ssl-cli's `mime`): the header
//! block, folded lines and parameters, `multipart/signed` parts and base64
//! bodies, and the `-text` headers. What reads writes back: the message
//! put in a `pkcs7-mime` part, and with its first part in a
//! `multipart/signed` message, reads again as the same message. Text in
//! canonical form is the same read whole or in two pieces.

use oxi_ssl_cli::mime::{self, Canonical, Envelope, Types};

use super::{Outcome, combine, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    let mut outcomes = Vec::new();
    let _ = mime::strip_text_headers(input);
    for ascii in [false, true] {
        let whole = mime::canonical(input, ascii);
        let mut pieces = Vec::new();
        let mut canonical = Canonical::new(ascii);
        let (first, second) = input.split_at(input.len() / 3);
        canonical.push(first, &mut pieces);
        canonical.push(second, &mut pieces);
        canonical.finish(&mut pieces);
        outcomes.push(round_trip("canonical text in two pieces", &whole, &pieces));
    }
    if let Ok(read) = mime::read(input) {
        let envelope = Envelope::default();
        let part = mime::write_part(&envelope, Types::Cms, Some("signed-data"), &read.message);
        outcomes.push(reread("pkcs7-mime part", &part, &read.message));
        if let Some(content) = read.content.as_deref()
            && !content.windows(4).any(|window| window == b"FUZZ")
        {
            let text = mime::write_signed(
                &envelope,
                Types::Pkcs7,
                "sha-256",
                "FUZZ",
                content,
                &read.message,
            );
            outcomes.push(reread("multipart/signed", &text, &read.message));
        }
    }
    combine(outcomes)
}

/// `text`, written here, read again: its message must be `message`.
fn reread(what: &str, text: &[u8], message: &[u8]) -> Outcome {
    match mime::read(text) {
        Ok(again) => round_trip(what, message, &again.message),
        Err(error) => Outcome::Mismatch(format!("{what} written here does not read: {error:?}")),
    }
}
