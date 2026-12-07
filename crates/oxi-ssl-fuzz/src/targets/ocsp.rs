//! OCSP requests and responses from BER and DER, written back byte for
//! byte; printed; every CertID of the 4.1.1 fixtures' CA looked up and its
//! validity window checked; the response verified with the CA as its
//! trust anchor, its signature unchecked so mutations reach the path,
//! authorization, and status checks; and the ResponseData signed again
//! with the CA's Ed25519 key, whose signature must then verify, which
//! checks that what oxi-ssl signs is what it checks.

use std::sync::OnceLock;

use oxi_ssl_asn1::{BitString, DateTime, Reader, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_ocsp::{
    BasicResponse, CertId, OcspRequest, OcspResponse, StatusCheck, VerifyOptions,
    default_signature_algorithm, print_request, print_response,
};
use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_x509::{Certificate, SerialNumber, TrustStore};

use super::{Outcome, combine, round_trip};

/// The fixtures' Ed25519 root, which signs `responses/ca.der`, and its key.
struct Ca {
    public: PublicKey,
    key: PrivateKey,
    store: TrustStore,
    ids: Vec<CertId>,
}

fn ca() -> Option<&'static Ca> {
    static CA: OnceLock<Option<Ca>> = OnceLock::new();
    CA.get_or_init(|| {
        let certificate = Certificate::from_pem(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/certs/ca.pem"
        )))
        .ok()?;
        let key = PrivateKey::from_pem(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/keys/ca.pem"
        )))
        .ok()?;
        let mut store = TrustStore::new();
        store.add(certificate.clone());
        let ids = [16u64, 17, 18, 0x20, 0x2c]
            .into_iter()
            .filter_map(|serial| {
                CertId::new(Digest::Sha1, &certificate, &SerialNumber::from(serial)).ok()
            })
            .collect();
        Some(Ca {
            public: certificate.public_key().ok()?,
            key,
            store,
            ids,
        })
    })
    .as_ref()
}

fn time() -> Option<DateTime> {
    DateTime::new(2026, 6, 1, 0, 0, 0).ok()
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let mut outcomes = Vec::new();
    if let Ok(request) = OcspRequest::from_der(input) {
        outcomes.push(round_trip("OcspRequest", input, request.to_der()));
        let _ = (print_request(&request), request.nonce());
        if let Some(signature) = request.signature()
            && let Some(Ok(key)) = signature
                .certificates()
                .first()
                .map(Certificate::public_key)
        {
            let _ = request.verify_signature(&key);
        }
    }
    if let Ok(response) = OcspResponse::from_der(input) {
        outcomes.push(round_trip("OcspResponse", input, response.to_der()));
        let _ = print_response(&response);
        if let (Ok(basic), Some(ca), Some(time)) = (response.basic(), ca(), time()) {
            outcomes.push(check(basic, ca, time));
        }
    }
    combine(outcomes)
}

/// Statuses, verification without the signature, and the signature made
/// again over what the response signs.
fn check(basic: &BasicResponse, ca: &Ca, time: DateTime) -> Outcome {
    let status = StatusCheck::new(time);
    for id in &ca.ids {
        if let Some(single) = basic.find(id) {
            let _ = single.check_validity(&status);
        }
    }
    let mut options = VerifyOptions::new(time);
    options.no_signature_verify = true;
    if let Ok(verified) = basic.verify(&ca.store, &options) {
        for id in &ca.ids {
            let _ = verified.status(id, &status);
        }
    }
    resign(basic, ca)
}

/// The response with its ResponseData as it signs it, signed by the CA:
/// its signature must verify.
fn resign(basic: &BasicResponse, ca: &Ca) -> Outcome {
    let Ok(algorithm) = default_signature_algorithm(&ca.key, None) else {
        return Outcome::Rejected;
    };
    let PrivateKey::Ed25519(key) = &ca.key else {
        return Outcome::Rejected;
    };
    let tbs = basic.signed_data();
    let signature = key.sign(tbs);
    let Ok(bits) = BitString::new(0, &signature) else {
        return Outcome::Rejected;
    };
    let mut writer = Writer::new();
    let written = writer.sequence(|w| {
        let mut reader = Reader::new(tbs);
        let element = reader.read_element().ok()?;
        w.element(element.tag(), element.contents());
        algorithm.encode(w);
        w.write(&bits);
        Some(())
    });
    if written.is_none() {
        return Outcome::Rejected;
    }
    let Ok(again) = BasicResponse::from_der(&writer.into_vec()) else {
        return Outcome::Rejected;
    };
    match again.verify_signature(&ca.public) {
        Ok(()) => Outcome::Accepted,
        Err(error) => Outcome::Mismatch(format!(
            "a ResponseData signed as oxi-ssl signs it fails its signature: {error}"
        )),
    }
}
