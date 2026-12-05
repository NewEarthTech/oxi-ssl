//! X.509 certificates from DER and PEM, every typed extension view, and
//! the Name and AlgorithmIdentifier readers on their own; every name is
//! also printed the ways `-nameopt` prints it.

use oxi_ssl_x509::{
    AuthorityInfoAccess, AuthorityKeyIdentifier, BasicConstraints, Certificate,
    CertificatePolicies, ExtendedKeyUsage, Extension, ExtensionValue, Extensions, IssuerAltName,
    KeyUsage, Name, NameConstraints, SignatureAlgorithm, SubjectAltName, SubjectKeyIdentifier,
};

use oxi_ssl_x509::name::{NameContext, NameFlags, object_name};

use super::{Outcome, combine, round_trip};
use crate::der_tree;

/// How deep the input's elements are tried as a Name and as an
/// AlgorithmIdentifier.
const ELEMENT_DEPTH: usize = 4;

pub(crate) fn run(input: &[u8]) -> Outcome {
    let mut outcomes = Vec::new();
    if let Ok(certificate) = Certificate::from_der(input) {
        outcomes.push(round_trip("Certificate", input, certificate.to_der()));
        outcomes.push(check(&certificate));
    }
    if let Ok(certificates) = Certificate::from_pem_all(input) {
        outcomes.extend(certificates.iter().map(check));
    }
    let _ = Certificate::from_pem(input);
    for element in der_tree::constructed_elements(input, ELEMENT_DEPTH) {
        outcomes.push(name(element));
        outcomes.push(signature_algorithm(element));
    }
    combine(outcomes)
}

/// Everything a parsed certificate offers: its fields, its names and
/// algorithms written back, every extension through every view, its key,
/// and its signature checked against its own key.
fn check(certificate: &Certificate) -> Outcome {
    let _ = (
        certificate.version(),
        certificate.serial_number().is_positive(),
        certificate.validity(),
        certificate.issuer_unique_id(),
        certificate.subject_unique_id(),
        certificate.signature_value().len(),
        certificate.tbs_der().len(),
    );
    let mut outcomes = vec![
        reread(certificate),
        name(&certificate.issuer().to_der()),
        name(&certificate.subject().to_der()),
        signature_algorithm(&certificate.signature_algorithm().to_der()),
        signature_algorithm(&certificate.tbs_signature().to_der()),
    ];
    outcomes.extend(certificate.extensions().iter().map(views));
    find_all(certificate.extensions());
    if let Ok(key) = certificate.public_key() {
        let _ = certificate.verify_signature(&key);
    }
    combine(outcomes)
}

/// A certificate's PEM reads back as the same certificate.
fn reread(certificate: &Certificate) -> Outcome {
    match Certificate::from_pem(certificate.to_pem().as_bytes()) {
        Ok(again) => round_trip("Certificate PEM", certificate.to_der(), again.to_der()),
        Err(error) => Outcome::Mismatch(format!("Certificate wrote PEM it refuses: {error}")),
    }
}

/// The ways `-nameopt` prints a name that the oracle's commands use.
const PRINTINGS: [NameFlags; 5] = [
    NameFlags::COMPAT,
    NameFlags::RFC2253,
    NameFlags::ONELINE,
    NameFlags::MULTILINE,
    NameFlags::DEFAULT,
];

/// A Name writes back the bytes it was read from, and prints every way.
fn name(der: &[u8]) -> Outcome {
    match Name::from_der(der) {
        Ok(name) => {
            for flags in PRINTINGS {
                for context in [NameContext::Field, NameContext::Indented(12)] {
                    let _ = name.print(flags, context);
                }
            }
            for attribute in name.attributes() {
                let _ = object_name(attribute.oid());
            }
            for attribute in name.attributes() {
                let _ = attribute.value().as_str();
            }
            round_trip("Name", der, &name.to_der())
        }
        Err(_) => Outcome::Rejected,
    }
}

/// An AlgorithmIdentifier writes DER that reads back and writes the same
/// DER. It need not be the input: an absent parameter that the registry
/// writes as NULL comes back as NULL.
fn signature_algorithm(der: &[u8]) -> Outcome {
    let Ok(algorithm) = SignatureAlgorithm::from_der(der) else {
        return Outcome::Rejected;
    };
    let written = algorithm.to_der();
    match SignatureAlgorithm::from_der(&written) {
        Ok(again) => round_trip("SignatureAlgorithm", &written, &again.to_der()),
        Err(error) => {
            Outcome::Mismatch(format!("SignatureAlgorithm wrote DER it refuses: {error}"))
        }
    }
}

/// The view for an extension's identifier writes back its value.
fn views(extension: &Extension) -> Outcome {
    combine([
        view::<BasicConstraints>(extension, "BasicConstraints"),
        view::<KeyUsage>(extension, "KeyUsage"),
        view::<ExtendedKeyUsage>(extension, "ExtendedKeyUsage"),
        view::<SubjectAltName>(extension, "SubjectAltName"),
        view::<IssuerAltName>(extension, "IssuerAltName"),
        view::<SubjectKeyIdentifier>(extension, "SubjectKeyIdentifier"),
        view::<AuthorityKeyIdentifier>(extension, "AuthorityKeyIdentifier"),
        view::<NameConstraints>(extension, "NameConstraints"),
        view::<CertificatePolicies>(extension, "CertificatePolicies"),
        view::<AuthorityInfoAccess>(extension, "AuthorityInfoAccess"),
    ])
}

fn view<T: ExtensionValue>(extension: &Extension, what: &str) -> Outcome {
    if *extension.oid() != T::OID {
        return Outcome::Rejected;
    }
    match extension.decode_value::<T>() {
        Ok(value) => round_trip(
            what,
            extension.value(),
            Extension::from_value(extension.critical(), &value).value(),
        ),
        Err(_) => Outcome::Rejected,
    }
}

fn find_all(extensions: &Extensions) {
    let _ = extensions.find::<BasicConstraints>();
    let _ = extensions.find::<KeyUsage>();
    let _ = extensions.find::<ExtendedKeyUsage>();
    let _ = extensions.find::<SubjectAltName>();
    let _ = extensions.find::<IssuerAltName>();
    let _ = extensions.find::<SubjectKeyIdentifier>();
    let _ = extensions.find::<AuthorityKeyIdentifier>();
    let _ = extensions.find::<NameConstraints>();
    let _ = extensions.find::<CertificatePolicies>();
    let _ = extensions.find::<AuthorityInfoAccess>();
}
