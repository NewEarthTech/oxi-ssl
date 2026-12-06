//! CMS and PKCS #7 messages from BER and PEM, written back byte for byte;
//! their DER rewrite read again; every SignedData signer's attributes read
//! through each view and its signatures checked without path validation;
//! a DigestedData's digest checked.

use oxi_ssl_asn1::DateTime;
use oxi_ssl_cms::{Content, ContentInfo, Limits, PKCS7_PEM_LABEL, SignedData, VerifyOptions};
use oxi_ssl_x509::{NameFlags, TrustStore};

use super::{Outcome, combine, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    let mut outcomes = Vec::new();
    if let Ok(message) = ContentInfo::from_ber_with(input, &Limits::default()) {
        outcomes.push(round_trip("ContentInfo", input, message.to_ber()));
        outcomes.push(check(&message));
    }
    if let Ok(message) = ContentInfo::from_pem(input) {
        outcomes.push(reread(&message));
    }
    combine(outcomes)
}

/// Everything a parsed message offers: its DER rewrite reads again and
/// rewrites to itself, its PEM reads back, and its content is checked.
fn check(message: &ContentInfo) -> Outcome {
    let mut outcomes = vec![reread(message)];
    if let Ok(der) = message.to_der() {
        outcomes.push(match ContentInfo::from_ber(&der) {
            Ok(again) => match again.to_der() {
                Ok(twice) => round_trip("ContentInfo DER rewrite", &der, &twice),
                Err(error) => Outcome::Mismatch(format!("DER rewrite fails again: {error}")),
            },
            Err(error) => Outcome::Mismatch(format!("DER rewrite does not read: {error}")),
        });
    }
    match message.content() {
        Content::SignedData(signed) => signed_data(signed),
        Content::DigestedData(digested) => {
            let _ = digested.verify(Some(b"content"));
        }
        _ => {}
    }
    combine(outcomes)
}

/// A message's PEM reads back as the same message.
fn reread(message: &ContentInfo) -> Outcome {
    match ContentInfo::from_pem(message.to_pem(PKCS7_PEM_LABEL).as_bytes()) {
        Ok(again) => round_trip("ContentInfo PEM", message.to_ber(), again.to_ber()),
        Err(error) => Outcome::Mismatch(format!("ContentInfo wrote PEM it refuses: {error}")),
    }
}

/// Reads every signer's attributes through every view and checks the
/// signatures with path validation off, against detached content when
/// the message carries none.
fn signed_data(signed: &SignedData) {
    for signer in signed.signer_infos() {
        if let Some(attributes) = signer.signed_attributes() {
            let _ = (
                attributes.to_der(),
                attributes.content_type(),
                attributes.message_digest(),
                attributes.signing_time(),
                attributes.algorithm_protection(),
                attributes.signing_certificate(),
            );
        }
        let _ = (signer.sid(), signer.digest_algorithm().digest());
    }
    let _ = signed.print_certificates(NameFlags::DEFAULT);
    let Ok(time) = DateTime::new(2026, 6, 1, 0, 0, 0) else {
        return;
    };
    let mut options = VerifyOptions::new(time);
    options.no_verify = true;
    options.content = Some(b"content");
    let _ = signed.verify(&TrustStore::new(), &options);
}
