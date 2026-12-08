//! CMS and PKCS #7 messages from BER and PEM, written back byte for byte;
//! their DER rewrite read again and printed as `cms -print` prints it,
//! under the multiline name options too, and as `pkcs7 -print` prints it;
//! every SignedData signer's attributes read through each view, a receipt
//! request among them written back and read again as itself, and its signatures
//! checked without path validation, all at once and signer by signer; a
//! receipt's content read and written back, and checked against the
//! message, and the receipt for the message's first signer made; a
//! DigestedData's digest checked; every EnvelopedData and AuthEnvelopedData
//! decrypted with a KEK, a password, and fixed ML-KEM-768, X25519, and
//! P-256 keys, every recipient written back as DER that reads as the same
//! recipient.

use std::sync::OnceLock;

use oxi_ssl_asn1::DateTime;
use oxi_ssl_cms::{
    Content, ContentInfo, DecryptOptions, DecryptionKey, Limits, PKCS7_PEM_LABEL, Receipt,
    ReceiptRequest, RecipientInfo, SignedData, VerifyOptions, oid,
};
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::{ec, ml_kem, x25519};
use oxi_ssl_rand::{Error as RandError, Rng};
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
    let _ = message.print();
    let _ = message.print_with(NameFlags::MULTILINE);
    let _ = message.print_pkcs7();
    match message.content() {
        Content::SignedData(signed) => outcomes.push(signed_data(signed)),
        Content::DigestedData(digested) => {
            let _ = digested.verify(Some(b"content"));
        }
        Content::EnvelopedData(enveloped) => {
            outcomes.push(recipients(enveloped.recipient_infos()));
            decrypt(message);
        }
        Content::AuthEnvelopedData(enveloped) => {
            outcomes.push(recipients(enveloped.recipient_infos()));
            decrypt(message);
        }
        _ => {}
    }
    combine(outcomes)
}

/// Each recipient's DER reads, inside an EnvelopedData of its own, as the
/// same recipient.
fn recipients(infos: &[RecipientInfo]) -> Outcome {
    let mut outcomes = Vec::new();
    for info in infos {
        let der = info.to_der();
        let mut set = vec![0x31];
        push_length(&mut set, der.len());
        set.extend_from_slice(&der);
        let mut body = vec![0x02, 0x01, 0x03];
        body.extend_from_slice(&set);
        // EncryptedContentInfo { data, aes-128-cbc }, its content left out.
        body.extend_from_slice(&[
            0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0x30,
            0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02,
        ]);
        let mut enveloped = vec![0x30];
        push_length(&mut enveloped, body.len());
        enveloped.extend_from_slice(&body);
        let mut wrapper = vec![0xa0];
        push_length(&mut wrapper, enveloped.len());
        wrapper.extend_from_slice(&enveloped);
        let mut content = vec![
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
        ];
        content.extend_from_slice(&wrapper);
        let mut message = vec![0x30];
        push_length(&mut message, content.len());
        message.extend_from_slice(&content);
        outcomes.push(match ContentInfo::from_ber(&message) {
            Ok(again) => match again.content() {
                Content::EnvelopedData(read) if read.recipient_infos() == [info.clone()] => {
                    Outcome::Accepted
                }
                _ => Outcome::Mismatch(String::from("a recipient reads back as another")),
            },
            Err(error) => Outcome::Mismatch(format!("a recipient's DER does not read: {error}")),
        });
    }
    combine(outcomes)
}

fn push_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

/// A fixed generator: decryption draws only blinding and the random key
/// of the countermeasure.
struct Fixed;

impl Rng for Fixed {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        dest.fill(0x5a);
        Ok(())
    }
}

/// The private keys every enveloped message is decrypted with.
fn keys() -> &'static [PrivateKey] {
    static KEYS: OnceLock<Vec<PrivateKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut keys = vec![
            PrivateKey::from(ml_kem::DecapsulationKey::from_seed(
                ml_kem::ParameterSet::MlKem768,
                &[7; 64],
            )),
            PrivateKey::from(x25519::PrivateKey::from_bytes(&[9; 32])),
        ];
        keys.extend(
            ec::PrivateKey::from_bytes(ec::Curve::P256, &[3; 32])
                .ok()
                .map(PrivateKey::from),
        );
        keys
    })
}

/// Decrypts an enveloped message every way a key can be given, PBKDF2
/// held to a few thousand iterations.
fn decrypt(message: &ContentInfo) {
    let mut options = DecryptOptions::default();
    options.max_iterations = 4096;
    options.content = Some(b"0123456789abcdef");
    let kek: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut ways = vec![
        DecryptionKey::Secret { key: kek, id: None },
        DecryptionKey::Password(b"fixture"),
    ];
    ways.extend(keys().iter().map(|key| DecryptionKey::PrivateKey {
        key,
        certificate: None,
    }));
    for way in &ways {
        let _ = message.decrypt(way, &options, &mut Fixed);
    }
}

/// A message's PEM reads back as the same message.
fn reread(message: &ContentInfo) -> Outcome {
    match ContentInfo::from_pem(message.to_pem(PKCS7_PEM_LABEL).as_bytes()) {
        Ok(again) => round_trip("ContentInfo PEM", message.to_ber(), again.to_ber()),
        Err(error) => Outcome::Mismatch(format!("ContentInfo wrote PEM it refuses: {error}")),
    }
}

/// Reads every signer's attributes through every view, a receipt request
/// written back and read again as itself, and checks the signatures
/// with path validation off, against detached content when the message
/// carries none, all at once and signer by signer. A receipt's Receipt is
/// read and written back and checked against the message itself, and the
/// receipt for the first signer's request is made.
fn signed_data(signed: &SignedData) -> Outcome {
    let mut outcomes = Vec::new();
    for signer in signed.signer_infos() {
        if let Some(attributes) = signer.signed_attributes() {
            let _ = (
                attributes.to_der(),
                attributes.content_type(),
                attributes.message_digest(),
                attributes.signing_time(),
                attributes.algorithm_protection(),
                attributes.signing_certificate(),
                attributes.message_signature_digest(),
            );
            if let Some(Ok(request)) = attributes.receipt_request() {
                let _ = request.print();
                if ReceiptRequest::from_der(&request.to_der()).as_ref() != Ok(&request) {
                    outcomes.push(Outcome::Mismatch(String::from(
                        "a receipt request reads back as another",
                    )));
                }
            }
        }
        let _ = (signer.sid(), signer.digest_algorithm().digest());
    }
    let content = signed.encapsulated_content();
    if *content.content_type() == oid::RECEIPT
        && let Some(der) = content.content()
        && let Ok(receipt) = Receipt::from_der(der)
    {
        outcomes.push(round_trip("Receipt", der, &receipt.to_der()));
        let _ = signed.check_receipt(signed);
    }
    let _ = signed.receipt();
    let _ = signed.print_certificates(NameFlags::DEFAULT);
    let Ok(time) = DateTime::new(2026, 6, 1, 0, 0, 0) else {
        return combine(outcomes);
    };
    let mut options = VerifyOptions::new(time);
    options.no_verify = true;
    options.content = Some(b"content");
    let _ = signed.verify(&TrustStore::new(), &options);
    let _ = signed.verify_each(&TrustStore::new(), &options);
    combine(outcomes)
}
