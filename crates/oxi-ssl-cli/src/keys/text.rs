//! The `-text` dump of a key, as OpenSSL 4.1 prints it.
//!
//! A header line names the parameter set, then each component follows as a
//! label line and its bytes in lowercase hex, two digits each, joined by
//! `:`, sixteen to a line indented four spaces, every line but the last of
//! a component ending in `:` (docs/research/pqc-oracle.md, "Text output").

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{KeyAlgorithm, PointFormat, PrivateKey, PublicKey, RsaPssParameters};
use oxi_ssl::pkey::ec;
use oxi_ssl::pkey::rsa::{RsaPrivateKey, RsaPublicKey};
use zeroize::Zeroizing;

use crate::commands::hex_pair;

/// Bytes per line of a component's hex dump.
const PER_LINE: usize = 16;

/// One part of a dump: a component, as its label and bytes, or a line of
/// its own.
enum Part<'a> {
    Bytes(&'static str, &'a [u8]),
    Line(String),
}

/// The components a dump prints, in order, and the lines after them.
struct Components<'a> {
    header: String,
    parts: Vec<Part<'a>>,
    trailer: String,
}

impl Components<'_> {
    /// The dump, built in one allocation of the size it needs, so a
    /// private key's dump leaves no copy behind when it is wiped.
    fn render(&self) -> Zeroizing<String> {
        let size = self.header.len()
            + 1
            + self.trailer.len()
            + self
                .parts
                .iter()
                .map(|part| match part {
                    Part::Bytes(label, bytes) => {
                        label.len() + 2 + bytes.len() * 3 + bytes.len().div_ceil(PER_LINE) * 5
                    }
                    Part::Line(line) => line.len() + 1,
                })
                .sum::<usize>();
        let mut out = Zeroizing::new(String::with_capacity(size));
        out.push_str(&self.header);
        out.push('\n');
        for part in &self.parts {
            let (label, bytes) = match part {
                Part::Bytes(label, bytes) => (label, bytes),
                Part::Line(line) => {
                    out.push_str(line);
                    out.push('\n');
                    continue;
                }
            };
            out.push_str(label);
            out.push_str(":\n");
            let lines = bytes.chunks(PER_LINE).count();
            for (index, line) in bytes.chunks(PER_LINE).enumerate() {
                out.push_str("    ");
                for (column, byte) in line.iter().enumerate() {
                    if column > 0 {
                        out.push(':');
                    }
                    for digit in hex_pair(*byte) {
                        out.push(char::from(digit));
                    }
                }
                if index + 1 < lines {
                    out.push(':');
                }
                out.push('\n');
            }
        }
        out.push_str(&self.trailer);
        out
    }
}

/// The parts of a dump with every component a label and its bytes.
fn bytes_parts<'a>(parts: &[(&'static str, &'a [u8])]) -> Vec<Part<'a>> {
    parts
        .iter()
        .map(|(label, bytes)| Part::Bytes(label, bytes))
        .collect()
}

/// `value` without its leading zero bytes, as the oracle prints an RSA
/// component.
fn minimal(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(value.len().saturating_sub(1));
    value.get(start..).unwrap_or_default()
}

/// An RSA public exponent: `label: 65537 (0x10001)` when it fits in 64
/// bits, and its bytes as a component otherwise.
fn exponent<'a>(label: &'static str, e: &'a [u8]) -> Part<'a> {
    let e = minimal(e);
    if e.len() > 8 {
        return Part::Bytes(label, e);
    }
    let value = e
        .iter()
        .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
    Part::Line(format!("{label}: {value} ({value:#x})"))
}

/// The lines an RSA-PSS key's restrictions add to its dump; nothing for an
/// RSA key.
fn pss_lines(algorithm: KeyAlgorithm, parameters: Option<&RsaPssParameters>) -> String {
    if algorithm != KeyAlgorithm::RsaPss {
        return String::new();
    }
    let Some(parameters) = parameters else {
        return "No PSS parameter restrictions\n".to_string();
    };
    let default = |is: bool| if is { " (default)" } else { "" };
    let salt = parameters.salt_length();
    format!(
        "PSS parameter restrictions:\n  Hash Algorithm: {}{}\n  Mask Algorithm: MGF1 with {}{}\n  Minimum Salt Length: {salt}{}\n  Trailer Field: 0x1 (default)\n",
        parameters.digest().name(),
        default(parameters.digest() == Algorithm::Sha1),
        parameters.mgf1_digest().name(),
        default(parameters.mgf1_digest() == Algorithm::Sha1),
        default(salt == 20),
    )
}

/// The dump of an RSA or RSA-PSS private key.
fn rsa_private_text(
    key: &RsaPrivateKey,
    algorithm: KeyAlgorithm,
    parameters: Option<&RsaPssParameters>,
) -> Zeroizing<String> {
    let public = key.public_key();
    let n = public.n();
    let e = public.e();
    let (d, p, q) = (key.d(), key.p(), key.q());
    let (dp, dq, qinv) = (key.dp(), key.dq(), key.qinv());
    Components {
        header: format!("Private-Key: ({} bit, 2 primes)", public.bits()),
        parts: vec![
            Part::Bytes("modulus", minimal(&n)),
            exponent("publicExponent", &e),
            Part::Bytes("privateExponent", minimal(&d)),
            Part::Bytes("prime1", minimal(&p)),
            Part::Bytes("prime2", minimal(&q)),
            Part::Bytes("exponent1", minimal(&dp)),
            Part::Bytes("exponent2", minimal(&dq)),
            Part::Bytes("coefficient", minimal(&qinv)),
        ],
        trailer: pss_lines(algorithm, parameters),
    }
    .render()
}

/// The dump of an RSA or RSA-PSS public key.
fn rsa_public_text(
    key: &RsaPublicKey,
    algorithm: KeyAlgorithm,
    parameters: Option<&RsaPssParameters>,
) -> String {
    let n = key.n();
    let e = key.e();
    let text = Components {
        header: format!("Public-Key: ({} bit)", key.bits()),
        parts: vec![
            Part::Bytes("Modulus", minimal(&n)),
            exponent("Exponent", &e),
        ],
        trailer: pss_lines(algorithm, parameters),
    }
    .render();
    text.as_str().to_string()
}

/// An EC key's header and trailer: `Private-Key: (256 bit field, 128 bit
/// security level)` and the curve's names.
fn ec_lines(kind: &str, curve: ec::Curve) -> (String, String) {
    let (bits, security) = match curve {
        ec::Curve::P256 => (256, 128),
        ec::Curve::P384 => (384, 192),
        _ => (521, 256),
    };
    (
        format!("{kind}: ({bits} bit field, {security} bit security level)"),
        format!(
            "ASN1 OID: {}\nNIST CURVE: {}\n",
            curve.name(),
            curve.nist_name()
        ),
    )
}

/// The public point in the form the key is written in.
fn ec_point(key: &ec::PublicKey, format: PointFormat) -> Vec<u8> {
    match format {
        PointFormat::Compressed => key.to_sec1(true),
        PointFormat::Hybrid => {
            let mut point = key.to_sec1(false);
            if let Some(odd) = point.last().map(|last| last & 1)
                && let Some(prefix) = point.first_mut()
            {
                *prefix = 6 | odd;
            }
            point
        }
        _ => key.to_sec1(false),
    }
}

/// The dump of a private key, wiped when dropped.
///
/// Returns `None` for a key oxi-ssl cannot print yet.
pub fn private_text(key: &PrivateKey) -> Option<Zeroizing<String>> {
    let header = format!("{} Private-Key:", key.algorithm().name());
    let rendered = match key {
        PrivateKey::MlKem(key) => {
            let dk = key.to_expanded();
            let mut parts = Vec::with_capacity(3);
            if let Some(seed) = key.seed() {
                parts.push(("seed", &seed[..]));
            }
            parts.push(("dk", &dk[..]));
            parts.push(("ek", key.encapsulation_key().as_bytes()));
            Components {
                header,
                parts: bytes_parts(&parts),
                trailer: String::new(),
            }
            .render()
        }
        PrivateKey::MlDsa(key) => {
            let expanded = key.to_expanded();
            let public = key.verifying_key();
            let mut parts = Vec::with_capacity(3);
            if let Some(seed) = key.seed() {
                parts.push(("seed", &seed[..]));
            }
            parts.push(("priv", &expanded[..]));
            parts.push(("pub", public.as_bytes()));
            Components {
                header,
                parts: bytes_parts(&parts),
                trailer: String::new(),
            }
            .render()
        }
        PrivateKey::SlhDsa(key) => {
            let bytes = key.to_bytes();
            let public = key.verifying_key();
            Components {
                header,
                parts: bytes_parts(&[("priv", &bytes[..]), ("pub", public.as_bytes())]),
                trailer: String::new(),
            }
            .render()
        }
        PrivateKey::X25519(key) => pair(header, key.as_bytes(), key.public_key().as_bytes()),
        PrivateKey::X448(key) => pair(header, key.as_bytes(), key.public_key().as_bytes()),
        PrivateKey::Ed25519(key) => pair(header, key.seed(), key.verifying_key().as_bytes()),
        PrivateKey::Ed448(key) => pair(header, key.seed(), key.verifying_key().as_bytes()),
        PrivateKey::Ec {
            key, point_format, ..
        } => {
            let (header, trailer) = ec_lines("Private-Key", key.curve());
            let scalar = key.to_bytes();
            let point = ec_point(key.public_key(), *point_format);
            Components {
                header,
                parts: bytes_parts(&[("priv", scalar.as_bytes()), ("pub", &point)]),
                trailer,
            }
            .render()
        }
        PrivateKey::Rsa(key) => rsa_private_text(key, KeyAlgorithm::Rsa, None),
        PrivateKey::RsaPss { key, parameters } => {
            rsa_private_text(key, KeyAlgorithm::RsaPss, parameters.as_ref())
        }
        _ => return None,
    };
    Some(rendered)
}

/// The dump of a key whose components are its private and public bytes.
fn pair(header: String, private: &[u8], public: &[u8]) -> Zeroizing<String> {
    Components {
        header,
        parts: bytes_parts(&[("priv", private), ("pub", public)]),
        trailer: String::new(),
    }
    .render()
}

/// The dump of a public key.
///
/// Returns `None` for a key oxi-ssl cannot print yet.
pub fn public_text(key: &PublicKey) -> Option<String> {
    let header = format!("{} Public-Key:", key.algorithm().name());
    let point;
    let (label, bytes, header, trailer) = match key {
        PublicKey::MlKem(key) => ("ek", key.as_bytes(), header, String::new()),
        PublicKey::MlDsa(key) => ("pub", key.as_bytes(), header, String::new()),
        PublicKey::SlhDsa(key) => ("pub", key.as_bytes(), header, String::new()),
        PublicKey::X25519(key) => ("pub", &key.as_bytes()[..], header, String::new()),
        PublicKey::X448(key) => ("pub", &key.as_bytes()[..], header, String::new()),
        PublicKey::Ed25519(key) => ("pub", &key.as_bytes()[..], header, String::new()),
        PublicKey::Ed448(key) => ("pub", &key.as_bytes()[..], header, String::new()),
        PublicKey::Rsa(key) => return Some(rsa_public_text(key, KeyAlgorithm::Rsa, None)),
        PublicKey::RsaPss { key, parameters } => {
            return Some(rsa_public_text(
                key,
                KeyAlgorithm::RsaPss,
                parameters.as_ref(),
            ));
        }
        PublicKey::Ec { key, point_format } => {
            let (header, trailer) = ec_lines("Public-Key", key.curve());
            point = ec_point(key, *point_format);
            ("pub", &point[..], header, trailer)
        }
        _ => return None,
    };
    let text = Components {
        header,
        parts: bytes_parts(&[(label, bytes)]),
        trailer,
    }
    .render();
    Some(text.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::slh_dsa::{ParameterSet, SigningKey};

    use super::{private_text, public_text};

    /// The oracle's dump of the SLH-DSA-SHA2-128s key made from the seed
    /// 00 01 .. 2f (docs/research/pqc-oracle.md, "Key generation from a
    /// seed").
    #[test]
    fn slh_dsa_dump_matches_the_oracle() {
        let seed: Vec<u8> = (0..48).collect();
        let key = SigningKey::from_seeds(
            ParameterSet::Sha2_128s,
            &seed[..16],
            &seed[16..32],
            &seed[32..],
        )
        .map(PrivateKey::from);
        let text = key.ok().as_ref().and_then(private_text);
        let expected = "SLH-DSA-SHA2-128s Private-Key:\n\
            priv:\n    \
            00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:\n    \
            10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f:\n    \
            20:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f:\n    \
            99:0c:e6:29:87:92:b1:28:84:6a:8e:4a:3a:68:95:4c\n\
            pub:\n    \
            20:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f:\n    \
            99:0c:e6:29:87:92:b1:28:84:6a:8e:4a:3a:68:95:4c\n";
        assert_eq!(text.as_deref().map(|t| t.as_str()), Some(expected));
    }

    #[test]
    fn public_dump_has_one_component() {
        let seed: Vec<u8> = (0..48).collect();
        let key = SigningKey::from_seeds(
            ParameterSet::Sha2_128s,
            &seed[..16],
            &seed[16..32],
            &seed[32..],
        )
        .map(|key| PrivateKey::from(key).public_key());
        let text = key.ok().as_ref().and_then(public_text);
        assert_eq!(
            text.as_deref(),
            Some(
                "SLH-DSA-SHA2-128s Public-Key:\npub:\n    \
                 20:21:22:23:24:25:26:27:28:29:2a:2b:2c:2d:2e:2f:\n    \
                 99:0c:e6:29:87:92:b1:28:84:6a:8e:4a:3a:68:95:4c\n"
            )
        );
    }
}
