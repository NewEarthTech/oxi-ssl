//! The `-text` dump of a key, as OpenSSL 4.1 prints it.
//!
//! A header line names the parameter set, then each component follows as a
//! label line and its bytes in lowercase hex, two digits each, joined by
//! `:`, sixteen to a line indented four spaces, every line but the last of
//! a component ending in `:` (docs/research/pqc-oracle.md, "Text output").

use oxi_ssl::pkcs::{PointFormat, PrivateKey, PublicKey};
use oxi_ssl::pkey::ec;
use zeroize::Zeroizing;

use crate::commands::hex_pair;

/// Bytes per line of a component's hex dump.
const PER_LINE: usize = 16;

/// The components a dump prints, in order, and the lines after them.
struct Components<'a> {
    header: String,
    parts: Vec<(&'static str, &'a [u8])>,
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
                .map(|(label, bytes)| {
                    label.len() + 2 + bytes.len() * 3 + bytes.len().div_ceil(PER_LINE) * 5
                })
                .sum::<usize>();
        let mut out = Zeroizing::new(String::with_capacity(size));
        out.push_str(&self.header);
        out.push('\n');
        for (label, bytes) in &self.parts {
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
                parts,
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
                parts,
                trailer: String::new(),
            }
            .render()
        }
        PrivateKey::SlhDsa(key) => {
            let bytes = key.to_bytes();
            let public = key.verifying_key();
            Components {
                header,
                parts: vec![("priv", &bytes[..]), ("pub", public.as_bytes())],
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
                parts: vec![("priv", scalar.as_bytes()), ("pub", &point)],
                trailer,
            }
            .render()
        }
        _ => return None,
    };
    Some(rendered)
}

/// The dump of a key whose components are its private and public bytes.
fn pair(header: String, private: &[u8], public: &[u8]) -> Zeroizing<String> {
    Components {
        header,
        parts: vec![("priv", private), ("pub", public)],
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
        PublicKey::Ec { key, point_format } => {
            let (header, trailer) = ec_lines("Public-Key", key.curve());
            point = ec_point(key, *point_format);
            ("pub", &point[..], header, trailer)
        }
        _ => return None,
    };
    let text = Components {
        header,
        parts: vec![(label, bytes)],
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
