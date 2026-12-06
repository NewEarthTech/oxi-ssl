//! Certificate requests (PKCS #10) from DER and PEM: every attribute and
//! requested extension, the self-signature, the PEM written back, and the
//! request built again from what was read.

use oxi_ssl_x509::{CertificateRequest, CertificateRequestBuilder, RequestAttribute};

use super::x509::{name, signature_algorithm, signed, views};
use super::{Outcome, combine, round_trip};

pub(crate) fn run(input: &[u8]) -> Outcome {
    let mut outcomes = Vec::new();
    if let Ok(request) = CertificateRequest::from_der(input) {
        outcomes.push(round_trip("CertificateRequest", input, request.to_der()));
        outcomes.push(check(&request));
    }
    if let Ok(request) = CertificateRequest::from_pem(input) {
        outcomes.push(check(&request));
    }
    combine(outcomes)
}

/// Everything a parsed request offers, its self-signature checked, and the
/// request written again two ways.
fn check(request: &CertificateRequest) -> Outcome {
    let _ = (
        request.challenge_password().map(|value| value.as_str()),
        request.signature_value().len(),
        request.verify_self_signature(),
    );
    let mut outcomes = vec![
        reread(request),
        rebuilt(request),
        name(&request.subject().to_der()),
        signature_algorithm(&request.signature_algorithm().to_der()),
    ];
    for attribute in request.attributes() {
        let _ = attribute.oid();
        match attribute {
            RequestAttribute::ExtensionRequest(extensions) => {
                outcomes.extend(extensions.iter().map(views));
                super::x509::find_all(extensions);
            }
            RequestAttribute::ChallengePassword(value) => {
                let _ = value.as_str();
            }
            RequestAttribute::UnstructuredName(values) => {
                values.iter().for_each(|value| {
                    let _ = value.as_str();
                });
            }
            _ => {}
        }
    }
    combine(outcomes)
}

/// A request's PEM reads back as the same request.
fn reread(request: &CertificateRequest) -> Outcome {
    match CertificateRequest::from_pem(request.to_pem().as_bytes()) {
        Ok(again) => round_trip("CertificateRequest PEM", request.to_der(), again.to_der()),
        Err(error) => {
            Outcome::Mismatch(format!("CertificateRequest wrote PEM it refuses: {error}"))
        }
    }
}

fn builder(request: &CertificateRequest) -> CertificateRequestBuilder {
    request.attributes().iter().cloned().fold(
        CertificateRequestBuilder::new(request.subject().clone()),
        CertificateRequestBuilder::attribute,
    )
}

/// The builder, given the subject, attributes, and key read, writes the
/// CertificationRequestInfo read whenever the key wrote its own
/// subjectPublicKeyInfo back; and what it writes reads back as the same
/// subject and attributes and builds the same info again.
fn rebuilt(request: &CertificateRequest) -> Outcome {
    let Ok(key) = request.public_key() else {
        return Outcome::Rejected;
    };
    let Ok(info) = builder(request).info_der(&key) else {
        return Outcome::Rejected;
    };
    if key.to_der() == request.subject_public_key_info() && info != request.info_der() {
        return round_trip("CertificateRequestBuilder", request.info_der(), &info);
    }
    let again = signed(
        &info,
        request.signature_algorithm(),
        request.signature_value(),
    )
    .map(|der| CertificateRequest::from_der(&der));
    let Some(Ok(again)) = again else {
        return Outcome::Mismatch(
            "CertificateRequestBuilder wrote a request the parser refuses".into(),
        );
    };
    if again.subject() != request.subject() || again.attributes() != request.attributes() {
        return Outcome::Mismatch(
            "CertificateRequestBuilder's request reads back different".into(),
        );
    }
    match again.public_key().map(|key| builder(&again).info_der(&key)) {
        Ok(Ok(info_again)) => round_trip("CertificateRequestBuilder again", &info, &info_again),
        _ => Outcome::Mismatch("CertificateRequestBuilder's request does not build again".into()),
    }
}
