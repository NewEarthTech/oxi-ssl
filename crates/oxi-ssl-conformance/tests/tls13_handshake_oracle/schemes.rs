//! The parts of `tls13_handshake_oracle`'s fixtures and oracle output
//! that name TLS 1.3 signature schemes and groups: which self-signed
//! fixture signs with a scheme, the ML-DSA chain, and what `s_client
//! -brief` and `s_server -trace` print about a TLS 1.3 handshake.

use std::collections::HashMap;
use std::sync::Arc;

use oxi_ssl::tls::{CertificateVerifier, CertifiedKey, PathVerifier, SignatureScheme};
use oxi_ssl_conformance::Oracle;

use super::support::{certificates, oracle_command, private_key, store};
use oxi_ssl_conformance::CommandDeadline;

/// The name of the self-signed fixture whose key signs with `scheme`: the
/// scheme's name, or one RSA key for the three digests of each kind of
/// RSASSA-PSS scheme.
pub fn fixture_name(scheme: SignatureScheme) -> &'static str {
    match scheme.name() {
        name if name.starts_with("rsa_pss_rsae_") => "rsa_pss_rsae",
        name if name.starts_with("rsa_pss_pss_") => "rsa_pss_pss",
        name => name,
    }
}

/// The self-signed fixture for `scheme` as a certified key.
pub fn self_certified(scheme: SignatureScheme) -> CertifiedKey {
    let name = fixture_name(scheme);
    CertifiedKey::new(
        certificates(&format!("self/{name}.pem")),
        private_key(&format!("self/{name}.key")),
    )
    .expect("certified key")
}

/// A verifier of servers' chains trusting the self-signed fixture for
/// `scheme`.
pub fn self_verifier(scheme: SignatureScheme) -> Arc<dyn CertificateVerifier> {
    let anchors = store(&format!("self/{}.pem", fixture_name(scheme)));
    Arc::new(PathVerifier::for_servers(anchors))
}

/// A verifier of clients' chains trusting the self-signed fixture for
/// `scheme`.
pub fn self_client_verifier(scheme: SignatureScheme) -> Arc<dyn CertificateVerifier> {
    let anchors = store(&format!("self/{}.pem", fixture_name(scheme)));
    Arc::new(PathVerifier::for_clients(anchors))
}

/// The three-level ML-DSA chain: leaf and intermediate, and its root.
pub fn chain_certified() -> (CertifiedKey, Arc<dyn CertificateVerifier>) {
    let mut chain = certificates("chain/leaf.pem");
    chain.extend(certificates("chain/intermediate.pem"));
    let certified = CertifiedKey::new(chain, private_key("chain/leaf.key")).expect("chain");
    (
        certified,
        Arc::new(PathVerifier::for_servers(store("chain/root.pem"))),
    )
}

/// The group `s_client -brief` printed: `Negotiated TLS1.3 group` for the
/// ML-KEM and hybrid groups, and for the others only `Peer Temp Key`, such
/// as `ECDH, prime256v1, 256 bits`, `X25519, 253 bits`, or for an FFDHE
/// group `DH, 2048 bits`.
pub fn brief_group(brief: &HashMap<String, String>) -> Option<String> {
    if let Some(group) = brief.get("Negotiated TLS1.3 group") {
        return Some(group.clone());
    }
    let key = brief.get("Peer Temp Key")?;
    let mut fields = key.split(", ");
    let name = match fields.next()? {
        "ECDH" => match fields.next()? {
            "prime256v1" => "secp256r1",
            other => other,
        },
        "X25519" => "x25519",
        "X448" => "x448",
        "DH" => {
            let bits = fields.next()?.strip_suffix(" bits")?;
            return Some(format!("ffdhe{bits}"));
        }
        other => other,
    };
    Some(name.to_string())
}

/// What `s_server -trace` printed about the handshake it sent: the cipher
/// suite and group of its ServerHello and the scheme of its
/// CertificateVerify.
pub struct Traced {
    pub suite: String,
    /// The code point of the group: the trace names x25519 `ecdh_x25519`
    /// and secp256r1 `secp256r1 (P-256)`, and ends every line with the code.
    pub group: Option<u16>,
    pub scheme: String,
}

pub fn traced(output: &str) -> Traced {
    let suite = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("cipher_suite {"))
        .filter_map(|rest| rest.split_whitespace().last())
        .next_back()
        .unwrap_or_default()
        .to_string();
    let after_server_hello = output
        .rfind("ServerHello, Length=")
        .map_or("", |at| &output[at..]);
    let group = after_server_hello
        .lines()
        .find_map(|line| line.trim().strip_prefix("NamedGroup: "))
        .and_then(|rest| rest.rsplit('(').next())
        .and_then(|code| code.trim_end_matches(')').parse().ok());
    let scheme = output
        .find("CertificateVerify, Length=")
        .map_or("", |at| &output[at..])
        .lines()
        .find_map(|line| line.trim().strip_prefix("Signature Algorithm: "))
        .filter(|rest| rest.contains("(0x"))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_string();
    Traced {
        suite,
        group,
        scheme,
    }
}

/// Whether `oracle` can sign and verify TLS 1.3 handshakes with `scheme`.
pub fn oracle_has_scheme(oracle: &Oracle, scheme: SignatureScheme) -> bool {
    let out = oracle_command(oracle)
        .args(["list", "-tls-signature-algorithms"])
        .output_in_time()
        .expect("oracle runs");
    String::from_utf8_lossy(&out.stdout)
        .split([':', '\n'])
        .any(|name| name.trim() == scheme.name())
}
