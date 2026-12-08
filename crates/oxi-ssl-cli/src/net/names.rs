//! The lists `-cipher`, `-ciphersuites`, `-groups`, `-sigalgs` and
//! `-alpn` take, read as the oracle reads them, and the names `s_client`
//! and `s_server` print for what a handshake agreed.

use oxi_ssl::tls::{
    CipherSuite, Ecdhe, GroupKind, NamedGroup, ProtocolVersion, SignatureScheme, Tls12CipherSuite,
    Tls12KeyExchange,
};

/// The words a list is split into: at `:`, and for `-cipher` at `,` and
/// spaces too, empty words dropped.
fn words<'a>(value: &'a str, separators: &'a [char]) -> impl Iterator<Item = &'a str> {
    value
        .split(|c| separators.contains(&c))
        .filter(|word| !word.is_empty())
}

/// The TLS 1.2 suites a `-cipher` string names, in order, as
/// openssl-ciphers(1) reads one: suite names, `DEFAULT`, `ALL`, `HIGH`,
/// `PSK`, and `@SECLEVEL=N`, which oxi-ssl takes and passes over; `!` or
/// `-` before a word takes its suites out, and `+` moves them to the end.
/// Words that name nothing oxi-ssl has are passed over, as the oracle
/// passes over a name it does not know; a string that leaves no suite is
/// refused, as `-cipher BOGUS` is.
pub fn tls12_suites(value: &[u8]) -> Option<Vec<Tls12CipherSuite>> {
    let value = std::str::from_utf8(value).ok()?;
    let mut list: Vec<Tls12CipherSuite> = Vec::new();
    let mut removed: Vec<Tls12CipherSuite> = Vec::new();
    for word in words(value, &[':', ',', ' ']) {
        let (op, name) = match word.as_bytes()[0] {
            b'!' | b'-' | b'+' => (word.as_bytes()[0], &word[1..]),
            _ => (0, word),
        };
        let named = suites_named(name);
        match op {
            b'!' => {
                removed.extend(&named);
                list.retain(|suite| !named.contains(suite));
            }
            b'-' => list.retain(|suite| !named.contains(suite)),
            b'+' => {
                let (moved, kept): (Vec<_>, Vec<_>) =
                    list.iter().partition(|suite| named.contains(suite));
                list = kept;
                list.extend(moved);
            }
            _ => {
                for suite in named {
                    if !list.contains(&suite) && !removed.contains(&suite) {
                        list.push(suite);
                    }
                }
            }
        }
    }
    (!list.is_empty()).then_some(list)
}

fn suites_named(name: &str) -> Vec<Tls12CipherSuite> {
    match name {
        "DEFAULT" | "ALL" | "HIGH" => Tls12CipherSuite::DEFAULT.to_vec(),
        "PSK" | "aPSK" => Tls12CipherSuite::ALL
            .iter()
            .copied()
            .filter(|suite| suite.key_exchange().uses_psk())
            .collect(),
        _ => Tls12CipherSuite::ALL
            .iter()
            .copied()
            .filter(|suite| suite.openssl_name() == name)
            .collect(),
    }
}

/// The TLS 1.3 suites a `-ciphersuites` string names: suite names split
/// at `:`. An empty string names none, which leaves TLS 1.2 alone; a
/// name oxi-ssl does not have is refused, as the oracle refuses one it
/// does not know.
pub fn tls13_suites(value: &[u8]) -> Option<Vec<CipherSuite>> {
    let value = std::str::from_utf8(value).ok()?;
    words(value, &[':'])
        .map(CipherSuite::from_name)
        .collect::<Option<Vec<_>>>()
}

/// What a `-groups` string asks for: the groups in tuples of comparable
/// strength, which a server goes through in order, and those that get a
/// key share in a client's first ClientHello. The FFDHE groups among them
/// serve TLS 1.3 and TLS 1.2's DHE suites alike.
#[derive(Debug, PartialEq, Eq)]
pub struct Groups {
    /// The groups, each tuple in order, the tuples in order.
    pub tuples: Vec<Vec<NamedGroup>>,
    /// The groups with a key share: those marked `*`, or the first when
    /// none is.
    pub key_shares: Vec<NamedGroup>,
}

impl Groups {
    /// The groups in order, as a client lists them.
    pub fn list(&self) -> Vec<NamedGroup> {
        self.tuples.concat()
    }
}

/// The groups a `-groups` or `-curves` string names, split at `:` and at
/// `/`, which in the oracle ends a tuple of groups of comparable strength.
/// A name may carry `?`, which passes it over when it names no group
/// oxi-ssl has, and `*`, which gives it a key share. `prime256v1` and the
/// curve names `P-256`, `P-384` and `P-521` name their groups, case aside,
/// as in the oracle. A group named twice keeps its first place, and a tuple
/// left with no group is dropped.
pub fn groups(value: &[u8]) -> Option<Groups> {
    let value = std::str::from_utf8(value).ok()?;
    let mut tuples: Vec<Vec<NamedGroup>> = Vec::new();
    let mut key_shares = Vec::new();
    for words_of_tuple in value.split('/') {
        let mut tuple = Vec::new();
        for word in words(words_of_tuple, &[':']) {
            let optional = word.contains('?');
            let share = word.contains('*');
            let name: String = word.chars().filter(|c| *c != '?' && *c != '*').collect();
            match group_named(&name) {
                Some(group)
                    if !tuple.contains(&group) && !tuples.iter().flatten().any(|g| *g == group) =>
                {
                    tuple.push(group);
                    if share {
                        key_shares.push(group);
                    }
                }
                Some(_) => {}
                None if optional => {}
                None => return None,
            }
        }
        if !tuple.is_empty() {
            tuples.push(tuple);
        }
    }
    if key_shares.is_empty() {
        key_shares.extend(tuples.first().and_then(|tuple| tuple.first()));
    }
    Some(Groups { tuples, key_shares })
}

fn group_named(name: &str) -> Option<NamedGroup> {
    let alias = match name.to_ascii_lowercase().as_str() {
        "prime256v1" | "p-256" => Some(NamedGroup::Secp256r1),
        "p-384" => Some(NamedGroup::Secp384r1),
        "p-521" => Some(NamedGroup::Secp521r1),
        _ => None,
    };
    alias
        .or_else(|| {
            NamedGroup::ALL
                .iter()
                .copied()
                .find(|group| group.name().eq_ignore_ascii_case(name))
        })
        .filter(|group| group.is_supported())
}

/// The signature schemes a `-sigalgs` string names, split at `:`: each by
/// its IANA name, or as `KEY+DIGEST` (`RSA+SHA256`, `RSA-PSS+SHA256`,
/// `ECDSA+SHA384`). A name oxi-ssl cannot use is refused.
pub fn sigalgs(value: &[u8]) -> Option<Vec<SignatureScheme>> {
    let value = std::str::from_utf8(value).ok()?;
    let mut schemes = Vec::new();
    for word in words(value, &[':']) {
        let scheme = match word.split_once('+') {
            Some((key, digest)) => paired(key, digest)?,
            None => SignatureScheme::from_name(word)?,
        };
        if !(scheme.is_supported() || scheme.is_supported_tls12()) {
            return None;
        }
        if !schemes.contains(&scheme) {
            schemes.push(scheme);
        }
    }
    (!schemes.is_empty()).then_some(schemes)
}

fn paired(key: &str, digest: &str) -> Option<SignatureScheme> {
    use SignatureScheme as S;
    Some(match (key, digest) {
        ("RSA", "SHA256") => S::RsaPkcs1Sha256,
        ("RSA", "SHA384") => S::RsaPkcs1Sha384,
        ("RSA", "SHA512") => S::RsaPkcs1Sha512,
        ("RSA-PSS" | "PSS", "SHA256") => S::RsaPssRsaeSha256,
        ("RSA-PSS" | "PSS", "SHA384") => S::RsaPssRsaeSha384,
        ("RSA-PSS" | "PSS", "SHA512") => S::RsaPssRsaeSha512,
        ("ECDSA", "SHA256") => S::EcdsaSecp256r1Sha256,
        ("ECDSA", "SHA384") => S::EcdsaSecp384r1Sha384,
        ("ECDSA", "SHA512") => S::EcdsaSecp521r1Sha512,
        _ => return None,
    })
}

/// The protocols an `-alpn` string names, split at `,`, empty names
/// dropped; none, or one over 255 bytes, is refused.
pub fn alpn(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    let names: Vec<Vec<u8>> = value
        .split(|&byte| byte == b',')
        .filter(|name| !name.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    (!names.is_empty() && names.iter().all(|name| name.len() <= 255)).then_some(names)
}

/// The version as the oracle names it: `TLSv1.3`, `TLSv1.2`.
pub fn version_name(version: ProtocolVersion) -> &'static str {
    match version {
        ProtocolVersion::Tls13 => "TLSv1.3",
        _ => "TLSv1.2",
    }
}

/// What `-brief` prints about the key exchange: `Negotiated TLS1.3
/// group: NAME` for an ML-KEM or hybrid group, and `Peer Temp Key: ...`
/// with the curve and its size for ECDHE, or `DH, 2048 bits` for an FFDHE
/// group, in TLS 1.3 as in TLS 1.2's DHE.
pub fn key_exchange_line(group: NamedGroup) -> String {
    match group.kind() {
        GroupKind::Ecdhe(curve) => format!("Peer Temp Key: {}", temp_key(curve)),
        GroupKind::Ffdhe(_) => format!(
            "Peer Temp Key: DH, {} bits",
            group.name().trim_start_matches("ffdhe")
        ),
        _ => format!("Negotiated TLS1.3 group: {}", group.name()),
    }
}

/// An ECDHE key as the oracle describes it: `X25519, 253 bits`, `ECDH,
/// prime256v1, 256 bits`.
fn temp_key(curve: Ecdhe) -> String {
    match curve {
        Ecdhe::X25519 => "X25519, 253 bits".to_string(),
        Ecdhe::X448 => "X448, 448 bits".to_string(),
        Ecdhe::Nist(curve) => {
            let (name, bits) = match curve.field_len() {
                32 => ("prime256v1", 256),
                48 => ("secp384r1", 384),
                _ => ("secp521r1", 521),
            };
            format!("ECDH, {name}, {bits} bits")
        }
    }
}

/// The digest `Hash used:` and `Peer signing digest:` name for a scheme:
/// its hash, or `UNDEF` for one that signs the message itself.
pub fn digest_name(scheme: SignatureScheme) -> &'static str {
    use oxi_ssl::hash::Algorithm;
    match scheme.digest() {
        Some(Algorithm::Sha256) => "SHA256",
        Some(Algorithm::Sha384) => "SHA384",
        Some(Algorithm::Sha512) => "SHA512",
        Some(Algorithm::Sha1) => "SHA1",
        _ => "UNDEF",
    }
}

/// Whether the server of a TLS 1.2 suite sends `ec_point_formats`, so the
/// client's `-brief` prints them: an ECDHE suite with a certificate, as
/// the oracle's server answers; ECDHE_PSK sends none.
pub fn uses_curves(suite: Tls12CipherSuite) -> bool {
    use oxi_ssl::tls::Tls12Authentication;
    suite.key_exchange() == Tls12KeyExchange::Ecdhe
        || suite.authentication() == Tls12Authentication::Ecdsa
}

#[cfg(test)]
mod tests {
    use super::{Groups, alpn, groups, sigalgs, tls12_suites, tls13_suites};
    use oxi_ssl::tls::{CipherSuite, NamedGroup, SignatureScheme, Tls12CipherSuite};

    #[test]
    fn cipher_strings_name_suites_and_pass_over_unknown_words() {
        assert_eq!(
            tls12_suites(b"BOGUS:AES128-GCM-SHA256"),
            Some(vec![Tls12CipherSuite::RsaAes128GcmSha256])
        );
        assert_eq!(tls12_suites(b"BOGUS"), None);
        assert_eq!(tls12_suites(b""), None);
        let psk = tls12_suites(b"PSK:!PSK-AES128-CCM").unwrap_or_default();
        assert!(psk.iter().all(|suite| suite.key_exchange().uses_psk()));
        assert!(!psk.contains(&Tls12CipherSuite::PskAes128Ccm));
        assert_eq!(
            tls12_suites(b"DEFAULT:@SECLEVEL=0").map(|list| list.len()),
            Some(Tls12CipherSuite::DEFAULT.len())
        );
    }

    #[test]
    fn suite_lists_refuse_unknown_names() {
        assert_eq!(
            tls13_suites(b"TLS_AES_128_GCM_SHA256"),
            Some(vec![CipherSuite::Aes128GcmSha256])
        );
        assert_eq!(tls13_suites(b""), Some(Vec::new()));
        assert_eq!(tls13_suites(b"bogus"), None);
    }

    #[test]
    fn groups_take_key_share_marks_and_optional_names() {
        assert_eq!(
            groups(b"x25519:?bogus:*secp256r1"),
            Some(Groups {
                tuples: vec![vec![NamedGroup::X25519, NamedGroup::Secp256r1]],
                key_shares: vec![NamedGroup::Secp256r1],
            })
        );
        assert_eq!(
            groups(b"P-384/X25519MLKEM768").map(|g| g.key_shares),
            Some(vec![NamedGroup::Secp384r1])
        );
        assert_eq!(groups(b"x25519:bogus"), None);
        let ffdhe = groups(b"ffdhe3072:x25519").expect("names groups");
        assert_eq!(ffdhe.list(), [NamedGroup::Ffdhe3072, NamedGroup::X25519]);
        assert_eq!(ffdhe.key_shares, [NamedGroup::Ffdhe3072]);
    }

    #[test]
    fn a_slash_ends_a_tuple_and_a_repeated_or_emptied_tuple_drops_out() {
        assert_eq!(
            groups(b"x25519/?bogus/ffdhe2048:ffdhe3072:x25519/x25519").map(|g| g.tuples),
            Some(vec![
                vec![NamedGroup::X25519],
                vec![NamedGroup::Ffdhe2048, NamedGroup::Ffdhe3072],
            ])
        );
    }

    #[test]
    fn sigalgs_take_iana_names_and_pairs() {
        assert_eq!(
            sigalgs(b"mldsa65:ECDSA+SHA256"),
            Some(vec![
                SignatureScheme::MlDsa65,
                SignatureScheme::EcdsaSecp256r1Sha256
            ])
        );
        assert_eq!(sigalgs(b""), None);
        assert_eq!(sigalgs(b"bogus"), None);
    }

    #[test]
    fn alpn_drops_empty_names() {
        assert_eq!(alpn(b",h2,,x"), Some(vec![b"h2".to_vec(), b"x".to_vec()]));
        assert_eq!(alpn(b""), None);
        assert_eq!(alpn(&[b'a'; 256]), None);
    }
}
