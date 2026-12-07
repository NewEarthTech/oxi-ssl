//! What `ocsp -port` reads from a client: the HTTP request read as the
//! responder reads it (`oxi_ssl_cli::http::read_request_from`), with every
//! bound it holds; the OCSP request in it read and written back byte for
//! byte; and the request answered by a responder over the 4.1.1
//! fixtures' Ed25519 CA, whose answer must read back successful, carry
//! one SingleResponse per CertID, and copy the request's nonce, and go out
//! in the HTTP response the server writes.
//!
//! The seeds are each fixture request posted, sent by `GET` in base64,
//! and a few requests the server refuses.

use std::sync::OnceLock;

use oxi_ssl_asn1::DateTime;
use oxi_ssl_cli::http::{Lines, Received, read_request_from, response_message};
use oxi_ssl_ocsp::{CertStatus, OcspRequest, OcspResponse, Responder, StatusSource};
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_x509::{Certificate, Extension, SerialNumber};

use super::{Outcome, round_trip};

/// The fixtures' Ed25519 root and its key.
struct Ca {
    certificate: Certificate,
    key: PrivateKey,
}

fn ca() -> Option<&'static Ca> {
    static CA: OnceLock<Option<Ca>> = OnceLock::new();
    CA.get_or_init(|| {
        Some(Ca {
            certificate: Certificate::from_pem(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/certs/ca.pem"
            )))
            .ok()?,
            key: PrivateKey::from_pem(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/keys/ca.pem"
            )))
            .ok()?,
        })
    })
    .as_ref()
}

/// Good for an even last octet, revoked for an odd one.
struct Alternate;

impl StatusSource for Alternate {
    fn status(
        &self,
        _ca: &Certificate,
        serial: &SerialNumber,
    ) -> Option<(CertStatus, Vec<Extension>)> {
        let status = if serial.as_bytes().last().is_some_and(|last| last & 1 == 1) {
            CertStatus::Revoked {
                time: DateTime::new(2026, 3, 1, 0, 0, 0).ok()?,
                reason: None,
            }
        } else {
            CertStatus::Good
        };
        Some((status, Vec::new()))
    }
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Ok(Received::Request { der, .. }) = read_request_from(&mut Lines::new(input)) else {
        return Outcome::Rejected;
    };
    let Ok(request) = OcspRequest::from_der(&der) else {
        return Outcome::Rejected;
    };
    let read = round_trip("request", &der, request.to_der());
    if !matches!(read, Outcome::Accepted) {
        return read;
    }
    let (Some(ca), Ok(now)) = (ca(), DateTime::new(2026, 12, 7, 0, 0, 0)) else {
        return Outcome::Mismatch("the fixtures do not load".into());
    };
    let cas = std::slice::from_ref(&ca.certificate);
    let Ok(responder) = Responder::new(cas, &ca.certificate, &ca.key) else {
        return Outcome::Mismatch("the CA's key does not fit it".into());
    };
    let Ok(response) = responder.respond_deterministic(&request, &Alternate, now) else {
        return Outcome::Mismatch("a request that reads gets no answer".into());
    };
    let message = response_message(None, response.to_der());
    let Some(body) = message.get(message.len() - response.to_der().len()..) else {
        return Outcome::Mismatch("the HTTP response lost its body".into());
    };
    let Ok(again) = OcspResponse::from_der(body) else {
        return Outcome::Mismatch("the answer does not read back".into());
    };
    let Ok(basic) = again.basic() else {
        return Outcome::Mismatch("the answer is not successful".into());
    };
    if basic.responses().len() != request.requests().len() {
        return Outcome::Mismatch("a CertID went unanswered".into());
    }
    if basic.nonce() != request.nonce() {
        return Outcome::Mismatch("the nonce was not copied".into());
    }
    Outcome::Accepted
}

/// Each fixture request posted and sent by `GET`, and refusals.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/requests"
    );
    let mut seeds = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "der"))
        .collect();
    names.sort();
    for path in names {
        let Ok(der) = std::fs::read(&path) else {
            continue;
        };
        let mut post =
            format!("POST / HTTP/1.0\r\nContent-Length: {}\r\n\r\n", der.len()).into_bytes();
        post.extend_from_slice(&der);
        seeds.push(post);
        let encoded = oxi_ssl_pem::base64::encode(&der)
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        seeds.push(format!("GET /{encoded} HTTP/1.0\r\n\r\n").into_bytes());
    }
    seeds.push(b"hello\r\n\r\n".to_vec());
    seeds.push(b"GET / HTTP/1.0\r\n\r\n".to_vec());
    seeds.push(b"POST / HTTP/1.0\r\n\r\n\x30\x84\x7f\xff\xff\xff".to_vec());
    seeds
}
