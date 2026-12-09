//! The `-text` dump of a key, as OpenSSL 4.1 prints it.
//!
//! A header line names the parameter set, then each component follows as a
//! label line and its bytes in lowercase hex, two digits each, joined by
//! `:`, sixteen to a line indented four spaces, every line but the last of
//! a component ending in `:` (docs/research/pqc-oracle.md, "Text output").

use std::fmt::Write as _;

use oxi_ssl::asn1::{Reader, Tag};
use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::{
    DhParameters, KeyAlgorithm, PointFormat, PrivateKey, PublicKey, RsaPssParameters,
    SubjectPublicKeyInfo,
};
use oxi_ssl::pkey::rsa::{RsaPrivateKey, RsaPublicKey};
use oxi_ssl::pkey::{dh, ec};
use zeroize::Zeroizing;

use crate::commands::hex_pair;

/// Bytes per line of a component's hex dump.
const PER_LINE: usize = 16;

/// One part of a dump: a component, as its label and bytes, a number as
/// OpenSSL prints one, or a line of its own.
enum Part<'a> {
    Bytes(&'a str, &'a [u8]),
    /// A number, big-endian without leading zeros, after a label that
    /// carries its own colon and padding: `label value (0xhex)` when it
    /// fits in 64 bits, else the label alone and the bytes' lines.
    Number(&'static str, &'a [u8]),
    /// An RSA key's number, big-endian without leading zeros, as the
    /// oracle prints one: `label:` and the bytes' lines, or, when it fits
    /// in 64 bits, on the label's line after the gap, `value (0xhex)`, or
    /// `0`. The gap is a space for `n`, `e`, `d`, and the quintuple, and
    /// nothing for a further prime's triplet.
    Rsa(&'a str, &'static str, &'a [u8]),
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
                    Part::Bytes(label, bytes)
                    | Part::Number(label, bytes)
                    | Part::Rsa(label, _, bytes) => {
                        label.len() + 45 + bytes.len() * 3 + bytes.len().div_ceil(PER_LINE) * 5
                    }
                    Part::Line(line) => line.len() + 1,
                })
                .sum::<usize>();
        let mut out = Zeroizing::new(String::with_capacity(size));
        out.push_str(&self.header);
        out.push('\n');
        for part in &self.parts {
            let bytes = match part {
                Part::Bytes(label, bytes) => {
                    out.push_str(label);
                    out.push_str(":\n");
                    bytes
                }
                Part::Number(label, bytes) => {
                    out.push_str(label);
                    if bytes.len() <= 8 {
                        let value = bytes
                            .iter()
                            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
                        out.push_str(&format!(" {value} ({value:#x})\n"));
                        continue;
                    }
                    out.push('\n');
                    bytes
                }
                Part::Rsa(label, gap, bytes) => {
                    out.push_str(label);
                    out.push(':');
                    if bytes.len() <= 8 {
                        let value = bytes
                            .iter()
                            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
                        // Written into the wiped buffer, which has room.
                        let _ = if value == 0 {
                            writeln!(out, "{gap}0")
                        } else {
                            writeln!(out, "{gap}{value} ({value:#x})")
                        };
                        continue;
                    }
                    out.push('\n');
                    bytes
                }
                Part::Line(line) => {
                    out.push_str(line);
                    out.push('\n');
                    continue;
                }
            };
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

/// The dump of an RSA or RSA-PSS private key: the quintuple, then each
/// further prime's triplet as `prime3`, `exponent3`, `coefficient3`, and so
/// on, as the oracle prints them.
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
    let others = key.other_primes();
    let labels: Vec<[String; 3]> = (3..others.len() + 3)
        .map(|index| {
            [
                format!("prime{index}"),
                format!("exponent{index}"),
                format!("coefficient{index}"),
            ]
        })
        .collect();
    let mut parts = vec![
        Part::Rsa("modulus", " ", minimal(&n)),
        exponent("publicExponent", &e),
        Part::Rsa("privateExponent", " ", minimal(&d)),
        Part::Rsa("prime1", " ", minimal(&p)),
        Part::Rsa("prime2", " ", minimal(&q)),
        Part::Rsa("exponent1", " ", minimal(&dp)),
        Part::Rsa("exponent2", " ", minimal(&dq)),
        Part::Rsa("coefficient", " ", minimal(&qinv)),
    ];
    for (labels, values) in labels.iter().zip(&others) {
        for (label, value) in labels.iter().zip(values) {
            parts.push(Part::Rsa(label, "", minimal(value)));
        }
    }
    Components {
        header: format!(
            "Private-Key: ({} bit, {} primes)",
            public.bits(),
            key.prime_count()
        ),
        parts,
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
            Part::Rsa("Modulus", " ", minimal(&n)),
            exponent("Exponent", &e),
        ],
        trailer: pss_lines(algorithm, parameters),
    }
    .render();
    text.as_str().to_string()
}

/// EC parameters as `ecparam -text` and `pkeyparam -text` print them: the
/// header with the curve's sizes, then its names.
pub fn ec_parameters_text(curve: ec::Curve) -> String {
    let (header, trailer) = ec_lines("EC-Parameters", curve);
    format!("{header}\n{trailer}")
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

/// What a DH or DHX key's file holds besides `p`, `g`, and `q`: the X9.42
/// `j` and validationParms, and the PKCS #3 privateValueLength.
#[derive(Default)]
struct DhExtras {
    j: Option<Vec<u8>>,
    seed: Option<Vec<u8>>,
    counter: Option<Vec<u8>>,
    private_value_length: Option<u32>,
}

impl DhExtras {
    /// Reads `j` and validationParms from the DER of X9.42 DomainParameters,
    /// `SEQUENCE { p, g, q, j OPTIONAL, SEQUENCE { seed, pgenCounter }
    /// OPTIONAL }`; PKCS #3 parameters have neither.
    fn read(algorithm: KeyAlgorithm, der: &[u8]) -> Self {
        let mut extras = Self::default();
        if algorithm != KeyAlgorithm::Dhx {
            return extras;
        }
        let Ok(mut fields) = Reader::new(der).read_sequence() else {
            return extras;
        };
        for _ in 0..3 {
            let _ = fields.read_element();
        }
        while let Ok(element) = fields.read_element() {
            if element.tag() == Tag::INTEGER {
                extras.j = Some(minimal(element.contents()).to_vec());
            } else if element.tag() == Tag::SEQUENCE {
                let mut validation = Reader::new(element.contents());
                if let (Ok(seed), Ok(counter)) =
                    (validation.read_element(), validation.read_element())
                {
                    extras.seed = seed.contents().get(1..).map(<[u8]>::to_vec);
                    extras.counter = Some(minimal(counter.contents()).to_vec());
                }
            }
        }
        extras
    }
}

/// The lines of a DH or DHX key's or parameters' domain: `GROUP: name` for
/// a named group, else `P`, `Q`, `G`, `J`, `SEED`, and `pcounter` as the
/// file holds them; then `recommended-private-length` for a PKCS #3
/// privateValueLength.
fn dh_domain<'a>(
    params: &dh::Params,
    p: &'a [u8],
    q: Option<&'a [u8]>,
    g: &'a [u8],
    extras: &'a DhExtras,
) -> Vec<Part<'a>> {
    let mut parts = Vec::new();
    if let Some(group) = params.group() {
        parts.push(Part::Line(format!("GROUP: {}", group.name())));
    } else {
        parts.push(Part::Number("P:   ", minimal(p)));
        if let Some(q) = q {
            parts.push(Part::Number("Q:   ", minimal(q)));
        }
        parts.push(Part::Number("G:   ", minimal(g)));
        if let Some(j) = &extras.j {
            parts.push(Part::Number("J:   ", j));
        }
        if let Some(seed) = &extras.seed {
            parts.push(Part::Bytes("SEED", seed));
        }
        if let Some(counter) = &extras.counter {
            let value = counter
                .iter()
                .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
            parts.push(Part::Line(format!("pcounter: {value}")));
        }
    }
    if let Some(bits) = extras.private_value_length {
        parts.push(Part::Line(format!(
            "recommended-private-length: {bits} bits"
        )));
    }
    parts
}

/// The extras of a DH or DHX public key, read from its SubjectPublicKeyInfo.
fn dh_key_extras(public: &PublicKey) -> DhExtras {
    let der = public.to_der();
    let mut extras = SubjectPublicKeyInfo::from_der(&der)
        .ok()
        .and_then(|spki| spki.algorithm.parameters())
        .map(|parameters| DhExtras::read(public.algorithm(), parameters))
        .unwrap_or_default();
    if let PublicKey::Dh(key) = public {
        extras.private_value_length = key.private_value_length();
    }
    extras
}

/// The dump of DH or DHX parameters, as `pkeyparam -text` prints it.
pub fn dh_parameters_text(parameters: &DhParameters) -> String {
    let params = parameters.params();
    let mut extras = DhExtras::read(parameters.algorithm(), &parameters.to_der());
    if let DhParameters::Pkcs3(pkcs3) = parameters {
        extras.private_value_length = pkcs3.private_value_length();
    }
    let (p, q, g) = (params.p(), params.q(), params.g());
    let text = Components {
        header: format!("DH Parameters: ({} bit)", params.bits()),
        parts: dh_domain(params, &p, q.as_deref(), &g, &extras),
        trailer: String::new(),
    }
    .render();
    text.as_str().to_string()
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
        PrivateKey::Dh(_) | PrivateKey::Dhx(_) => {
            let x = key.dh_key()?.to_bytes();
            let public = key.public_key();
            let y = public.dh_key()?.to_bytes();
            let params = public.dh_key()?.params();
            let extras = dh_key_extras(&public);
            let (p, q, g) = (params.p(), params.q(), params.g());
            let mut parts = vec![
                Part::Number("private-key:", minimal(x.as_bytes())),
                Part::Number("public-key:", minimal(&y)),
            ];
            parts.extend(dh_domain(params, &p, q.as_deref(), &g, &extras));
            Components {
                header: format!("DH Private-Key: ({} bit)", params.bits()),
                parts,
                trailer: String::new(),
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
        PublicKey::Dh(_) | PublicKey::Dhx(_) => {
            let dh = key.dh_key()?;
            let y = dh.to_bytes();
            let params = dh.params();
            let extras = dh_key_extras(key);
            let (p, q, g) = (params.p(), params.q(), params.g());
            let mut parts = vec![Part::Number("public-key:", minimal(&y))];
            parts.extend(dh_domain(params, &p, q.as_deref(), &g, &extras));
            let text = Components {
                header: format!("DH Public-Key: ({} bit)", params.bits()),
                parts,
                trailer: String::new(),
            }
            .render();
            return Some(text.as_str().to_string());
        }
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

    /// The oracle's dumps of the textbook key 61 * 53 * 59 with e = 17 and
    /// of the same key with t_3 = 0: every number fits in 64 bits, so each is
    /// printed on its label's line, after a space for the quintuple and with
    /// none for the triplet (docs/research/rsa-multi-prime.md, "Text").
    #[test]
    fn a_three_prime_dump_matches_the_oracle() {
        use oxi_ssl::pkey::rsa::RsaPrivateKey;
        let dump = |t_3: &[u8]| {
            let key = RsaPrivateKey::read_components(
                &[0x02, 0xe9, 0x1b],
                &[17],
                &[0x01, 0x23, 0x11],
                [&[61], &[53], &[53], &[49], &[38]],
                &[[&[59], &[41], t_3]],
            );
            let key = key.map(PrivateKey::from).ok();
            key.as_ref()
                .and_then(private_text)
                .map(|text| text.as_str().to_string())
        };
        let expected = "Private-Key: (18 bit, 3 primes)\n\
            modulus: 190747 (0x2e91b)\n\
            publicExponent: 17 (0x11)\n\
            privateExponent: 74513 (0x12311)\n\
            prime1: 61 (0x3d)\n\
            prime2: 53 (0x35)\n\
            exponent1: 53 (0x35)\n\
            exponent2: 49 (0x31)\n\
            coefficient: 38 (0x26)\n\
            prime3:59 (0x3b)\n\
            exponent3:41 (0x29)\n\
            coefficient3:54 (0x36)\n";
        assert_eq!(dump(&[54]).as_deref(), Some(expected));
        let zero = expected.replace("coefficient3:54 (0x36)", "coefficient3:0");
        assert_eq!(dump(&[0]).as_deref(), Some(zero.as_str()));
    }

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
