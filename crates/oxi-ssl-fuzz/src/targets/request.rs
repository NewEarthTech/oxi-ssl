//! Certificate requests (PKCS #10) from DER and PEM: every attribute and
//! requested extension, the self-signature, the PEM written back, and the
//! request built again from what was read.

use oxi_ssl_asn1::{Element, Reader, Tag, Writer};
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

/// The CertificationRequestInfo `info` in the form the builder writes: the
/// attributes field written empty when it is absent, and the attributes and
/// each one's values sorted into DER order. The reader takes all three
/// departures, as `openssl req` 4.1.1 and 3.5.10 do, and the builder writes
/// only what RFC 2986 and DER ask: the field is not OPTIONAL, and DER sorts
/// the encodings of a SET OF (X.690 11.6). `None` when `info` is not a
/// SEQUENCE of three elements and an optional `[0]` of attributes.
fn der_form(info: &[u8]) -> Option<Vec<u8>> {
    let mut whole = Reader::new(info);
    let mut fields = whole.read_sequence().ok()?;
    let head = [
        fields.read_element().ok()?,
        fields.read_element().ok()?,
        fields.read_element().ok()?,
    ];
    let mut attributes = Vec::new();
    if let Some(mut set) = fields
        .read_optional_constructed(Tag::context_constructed(0))
        .ok()?
    {
        while !set.is_empty() {
            let mut attribute = set.read_sequence().ok()?;
            let oid = attribute.read_element().ok()?;
            let mut set_of_values = attribute.read_set().ok()?;
            attribute.finish().ok()?;
            let mut values = Vec::new();
            while !set_of_values.is_empty() {
                values.push(encoding(set_of_values.read_element().ok()?));
            }
            values.sort();
            let mut writer = Writer::new();
            writer.sequence(|w| {
                w.element(oid.tag(), oid.contents());
                w.element(Tag::SET, &values.concat());
            });
            attributes.push(writer.into_vec());
        }
    }
    fields.finish().ok()?;
    whole.finish().ok()?;
    attributes.sort();
    let mut writer = Writer::new();
    writer.sequence(|w| {
        for element in head {
            w.element(element.tag(), element.contents());
        }
        w.element(Tag::context_constructed(0), &attributes.concat());
    });
    Some(writer.into_vec())
}

fn encoding(element: Element<'_>) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(element.tag(), element.contents());
    writer.into_vec()
}

/// The builder, given the subject, attributes, and key read, writes the
/// CertificationRequestInfo read in [`der_form`] whenever the key wrote its
/// own subjectPublicKeyInfo back; and what it writes reads back as the same
/// subject and attributes, in DER order when the info read was in it, and
/// builds the same info again.
fn rebuilt(request: &CertificateRequest) -> Outcome {
    let Ok(key) = request.public_key() else {
        return Outcome::Rejected;
    };
    let Ok(info) = builder(request).info_der(&key) else {
        return Outcome::Rejected;
    };
    let Some(der_form) = der_form(request.info_der()) else {
        return Outcome::Mismatch(
            "CertificateRequest read an info that is not RFC 2986's shape".into(),
        );
    };
    if key.to_der() == request.subject_public_key_info() && info != der_form {
        return round_trip("CertificateRequestBuilder", &der_form, &info);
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
    let same_attributes = if der_form == request.info_der() {
        again.attributes() == request.attributes()
    } else {
        again.attributes().len() == request.attributes().len()
    };
    if again.subject() != request.subject() || !same_attributes {
        return Outcome::Mismatch(
            "CertificateRequestBuilder's request reads back different".into(),
        );
    }
    match again.public_key().map(|key| builder(&again).info_der(&key)) {
        Ok(Ok(info_again)) => round_trip("CertificateRequestBuilder again", &info, &info_again),
        _ => Outcome::Mismatch("CertificateRequestBuilder's request does not build again".into()),
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::{ObjectIdentifier, Reader, Tag, Writer};
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;
    use oxi_ssl_x509::name::attribute::COMMON_NAME;
    use oxi_ssl_x509::{
        Algorithm, AttributeValue, CertificateRequestBuilder, Name, RequestAttribute,
    };

    use super::super::Outcome;
    use super::super::x509::signed;

    const PW: &[u8] = &[0x0c, 0x02, b'p', b'w'];
    const PX: &[u8] = &[0x0c, 0x02, b'p', b'x'];

    fn attribute(oid: &ObjectIdentifier, values: &[&[u8]]) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(oid);
            w.element(Tag::SET, &values.concat());
        });
        writer.into_vec()
    }

    /// A request for an Ed25519 key with these encodings in its attributes
    /// field, or with no field, under a signature over another info: the
    /// target's checks do not need it to verify.
    fn request(attributes: Option<&[Vec<u8>]>) -> Vec<u8> {
        let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
        let subject = Name::from_attributes([(COMMON_NAME, AttributeValue::Utf8("x".into()))]);
        let algorithm = Algorithm::for_key(key.algorithm(), None).expect("Ed25519");
        let template = CertificateRequestBuilder::new(subject.clone())
            .sign_deterministic(&key, algorithm)
            .expect("sign");
        let spki = key.public_key().to_der();
        let spki = Reader::new(&spki).read_element().expect("spki");
        let mut info = Writer::new();
        info.sequence(|w| {
            w.write(&0u64);
            subject.encode(w);
            w.element(spki.tag(), spki.contents());
            if let Some(attributes) = attributes {
                w.element(Tag::context_constructed(0), &attributes.concat());
            }
        });
        signed(
            &info.into_vec(),
            template.signature_algorithm(),
            template.signature_value(),
        )
        .expect("assemble")
    }

    #[test]
    fn the_builder_writes_the_der_form_of_what_the_reader_takes() {
        let cp = &RequestAttribute::CHALLENGE_PASSWORD;
        let un = &RequestAttribute::UNSTRUCTURED_NAME;
        let sorted = [attribute(cp, &[PW]), attribute(un, &[PW, PX])];
        let cases = [
            ("attributes in DER order", Some(sorted.to_vec())),
            ("an empty attributes field", Some(vec![])),
            ("no attributes field", None),
            (
                "attributes out of DER order",
                Some(vec![attribute(un, &[PW, PX]), attribute(cp, &[PW])]),
            ),
            (
                "values out of DER order",
                Some(vec![attribute(cp, &[PW]), attribute(un, &[PX, PW])]),
            ),
        ];
        for (case, attributes) in cases {
            assert_eq!(
                super::run(&request(attributes.as_deref())),
                Outcome::Accepted,
                "{case}"
            );
        }
    }

    #[test]
    fn the_der_form_adds_the_field_and_sorts_attributes_and_values() {
        let cp = &RequestAttribute::CHALLENGE_PASSWORD;
        let un = &RequestAttribute::UNSTRUCTURED_NAME;
        let info = |der: &[u8]| {
            oxi_ssl_x509::CertificateRequest::from_der(der)
                .expect("reads")
                .info_der()
                .to_vec()
        };
        let sorted = info(&request(Some(&[
            attribute(cp, &[PW]),
            attribute(un, &[PW, PX]),
        ])));
        let shuffled = info(&request(Some(&[
            attribute(un, &[PX, PW]),
            attribute(cp, &[PW]),
        ])));
        assert_ne!(sorted, shuffled);
        assert_eq!(super::der_form(&shuffled), Some(sorted.clone()));
        assert_eq!(super::der_form(&sorted), Some(sorted));
        let empty = info(&request(Some(&[])));
        assert_eq!(super::der_form(&info(&request(None))), Some(empty));
    }
}
