//! How `s_client` and `s_server` describe certificates: names, dates, key
//! sizes, and signature algorithms, as the oracle prints them.

use oxi_ssl::pkcs::PublicKey;
use oxi_ssl::pkey::ec::Curve;
use oxi_ssl::pkey::ml_dsa;
use oxi_ssl::x509::name::{NameFlags, object_name};
use oxi_ssl::x509::{Certificate, NameContext, Time};

/// A name as the commands print it after `s:`, `subject=`, `depth=N`.
pub fn name(name: &oxi_ssl::x509::Name, flags: NameFlags) -> Vec<u8> {
    name.print(flags, NameContext::Indented(0))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A certificate time as the oracle prints it: `Jan  1 00:00:00 2026 GMT`.
pub fn time(time: &Time) -> String {
    let at = time.date_time();
    let month = MONTHS
        .get(usize::from(at.month()).saturating_sub(1))
        .copied()
        .unwrap_or("???");
    format!(
        "{month} {:>2} {:02}:{:02}:{:02} {} GMT",
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.year()
    )
}

/// The curve name OpenSSL gives an EC key.
fn curve_name(curve: Curve) -> &'static str {
    match curve.field_len() {
        32 => "prime256v1",
        48 => "secp384r1",
        _ => "secp521r1",
    }
}

/// A key's size in bits, as `Server public key is N bit` gives it.
pub fn key_bits(key: &PublicKey) -> usize {
    match key {
        PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. } => key.bits(),
        PublicKey::Ec { key, .. } => match key.curve().field_len() {
            32 => 256,
            48 => 384,
            _ => 521,
        },
        PublicKey::Ed448(_) | PublicKey::X448(_) => 456,
        PublicKey::MlDsa(key) => match key.parameter_set() {
            ml_dsa::ParameterSet::MlDsa44 => 1312 * 8,
            ml_dsa::ParameterSet::MlDsa65 => 1952 * 8,
            _ => 2592 * 8,
        },
        // An SLH-DSA public key is 2n bytes for security 8n bits.
        PublicKey::SlhDsa(key) => {
            let name = key.parameter_set().name();
            if name.contains("128") {
                256
            } else if name.contains("192") {
                384
            } else {
                512
            }
        }
        _ => 256,
    }
}

/// The `a:` line of a certificate in the chain: its key and signature
/// algorithm.
pub fn algorithms(certificate: &Certificate) -> String {
    let key = match certificate.public_key() {
        Ok(key @ PublicKey::Ec { .. }) => {
            let curve = match &key {
                PublicKey::Ec { key, .. } => curve_name(key.curve()),
                _ => "",
            };
            format!("EC, ({curve})")
        }
        Ok(key) => format!("{}, {} (bit)", key.algorithm().name(), key_bits(&key)),
        Err(_) => "UNKNOWN".to_string(),
    };
    let oid = certificate.signature_algorithm().oid();
    let signature = object_name(oid).map_or_else(|| oid.to_string(), |(_, long)| long.to_string());
    format!("PKEY: {key}; sigalg: {signature}")
}

/// The chain, as `Certificate chain` lists it: each certificate's
/// subject, issuer, algorithms and dates, and with `pem` its PEM too.
pub fn chain(certificates: &[Certificate], flags: NameFlags, pem: bool) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    for (depth, certificate) in certificates.iter().enumerate() {
        lines.push(
            [
                format!("{depth:2} s:").as_bytes(),
                &name(certificate.subject(), flags),
            ]
            .concat(),
        );
        lines.push([b"   i:".as_slice(), &name(certificate.issuer(), flags)].concat());
        lines.push(format!("   a:{}", algorithms(certificate)).into_bytes());
        let validity = certificate.validity();
        lines.push(
            format!(
                "   v:NotBefore: {}; NotAfter: {}",
                time(&validity.not_before),
                time(&validity.not_after)
            )
            .into_bytes(),
        );
        if pem {
            lines.extend(pem_lines(certificate));
        }
    }
    lines
}

/// A certificate's PEM, a line at a time.
pub fn pem_lines(certificate: &Certificate) -> Vec<Vec<u8>> {
    certificate
        .to_pem()
        .lines()
        .map(|line| line.as_bytes().to_vec())
        .collect()
}
