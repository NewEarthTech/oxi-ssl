//! The text that command-line options take, read by the parsers that read
//! it, called directly: distinguished names (`-subj`, `string_mask`),
//! password sources, `host:port`, `s_client`'s and `s_server`'s list
//! options, `-nameopt`, IP addresses, dotted object identifiers, decimal
//! and hexadecimal numbers, `-pkeyopt` values, ML key format lists, and
//! every algorithm, group, suite, and scheme name.
//!
//! Every argument of the input goes to every parser. A pair of arguments
//! whose first names an option `s_client` and `s_server` share is that
//! option and its value, as on their command lines.

use core::str::FromStr;

use oxi_ssl_asn1::ObjectIdentifier;
use oxi_ssl_bignum::Uint;
use oxi_ssl_cli::dn::{self, StringMask, Strings};
use oxi_ssl_cli::keys::{self, pass::Source};
use oxi_ssl_cli::net::address::HostPort;
use oxi_ssl_cli::net::names;
use oxi_ssl_cli::net::options::Tls;
use oxi_ssl_x509::{IpAddress, Name, NameFlags, NameOptions, Purpose};

use super::{Outcome, combine};

/// The options [`Tls::option`] records, without their dash.
const TLS_OPTIONS: [&str; 26] = [
    "tls1",
    "tls1_1",
    "tls1_2",
    "tls1_3",
    "no_tls1",
    "no_tls1_1",
    "no_tls1_2",
    "no_tls1_3",
    "no_ssl3",
    "cipher",
    "ciphersuites",
    "groups",
    "curves",
    "sigalgs",
    "min_protocol",
    "max_protocol",
    "alpn",
    "psk",
    "psk_identity",
    "keylogfile",
    "no_ticket",
    "no_middlebox",
    "no_etm",
    "no_ems",
    "allow_no_dhe_kex",
    "prefer_no_dhe_kex",
];

/// The options that take no value.
const TLS_FLAGS: [&str; 15] = [
    "tls1",
    "tls1_1",
    "tls1_2",
    "tls1_3",
    "no_tls1",
    "no_tls1_1",
    "no_tls1_2",
    "no_tls1_3",
    "no_ssl3",
    "no_ticket",
    "no_middlebox",
    "no_etm",
    "no_ems",
    "allow_no_dhe_kex",
    "prefer_no_dhe_kex",
];

pub(crate) fn run(input: &[u8]) -> Outcome {
    let args: Vec<&[u8]> = input.split(|&byte| byte == 0).collect();
    let mut outcomes = vec![tls_options(&args)];
    for arg in &args {
        outcomes.push(name(arg));
        outcomes.push(lists(arg));
        bytes(arg);
        if let Ok(text) = core::str::from_utf8(arg) {
            outcomes.push(object_identifier(text));
            outcomes.push(number(text));
            outcomes.push(registries(text));
            outcomes.push(ip_address(text));
            name_options(text);
        }
    }
    combine(outcomes)
}

/// A `-subj` string under each `string_mask` and input encoding: whatever
/// reads writes DER that reads back as the same name.
fn name(arg: &[u8]) -> Outcome {
    let _ = StringMask::parse(arg);
    let masks = [StringMask::UTF8_ONLY, StringMask::ANY];
    combine(masks.into_iter().flat_map(|mask| {
        [false, true].map(|utf8| {
            let Ok((name, _notes)) = dn::parse_name_with(arg, "subject", Strings { mask, utf8 })
            else {
                return Outcome::Rejected;
            };
            let der = name.to_der();
            match Name::from_der(&der) {
                Ok(again) => super::round_trip("Name from -subj", &der, &again.to_der()),
                Err(error) => {
                    Outcome::Mismatch(format!("a -subj name wrote DER it refuses: {error}"))
                }
            }
        })
    }))
}

/// The list options of `s_client` and `s_server`. A list of suites or
/// schemes, written back as their names, reads as the same list.
fn lists(arg: &[u8]) -> Outcome {
    let _ = (names::groups(arg), names::alpn(arg));
    let tls12 = names::tls12_suites(arg).map_or(Outcome::Rejected, |suites| {
        let text = suites
            .iter()
            .map(|suite| suite.openssl_name())
            .collect::<Vec<_>>()
            .join(":");
        match names::tls12_suites(text.as_bytes()) {
            Some(again) if again == suites => Outcome::Accepted,
            _ => Outcome::Mismatch(
                "-cipher: a list written as its names reads as another list".into(),
            ),
        }
    });
    let tls13 = names::tls13_suites(arg).map_or(Outcome::Rejected, |suites| {
        let text = suites
            .iter()
            .map(|suite| suite.name())
            .collect::<Vec<_>>()
            .join(":");
        match names::tls13_suites(text.as_bytes()) {
            Some(again) if again == suites => Outcome::Accepted,
            _ => Outcome::Mismatch(
                "-ciphersuites: a list written as its names reads as another list".into(),
            ),
        }
    });
    let sigalgs = names::sigalgs(arg).map_or(Outcome::Rejected, |schemes| {
        let text = schemes
            .iter()
            .map(|scheme| scheme.name())
            .collect::<Vec<_>>()
            .join(":");
        match names::sigalgs(text.as_bytes()) {
            Some(again) if again == schemes => Outcome::Accepted,
            _ => Outcome::Mismatch(
                "-sigalgs: a list written as its names reads as another list".into(),
            ),
        }
    });
    combine([tls12, tls13, sigalgs])
}

/// The shared options in the order given, a flag alone and any other
/// option with the argument after it, then the settings they make and the
/// pre-shared key.
fn tls_options(args: &[&[u8]]) -> Outcome {
    let mut tls = Tls::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let bare = arg.strip_prefix(b"-").unwrap_or(arg);
        let Some(&option) = TLS_OPTIONS.iter().find(|name| name.as_bytes() == bare) else {
            continue;
        };
        let value: &[u8] = if TLS_FLAGS.contains(&option) {
            b""
        } else {
            rest.next().copied().unwrap_or_default()
        };
        tls.option(option, value);
    }
    let _ = (tls.conflict(), tls.psk_key(b"Client_identity"));
    tls.settings()
        .map_or(Outcome::Rejected, |_| Outcome::Accepted)
}

/// Password sources, `host:port`, and the `-pkeyopt` readers.
fn bytes(arg: &[u8]) {
    let _ = (Source::parse(arg), HostPort::parse(arg));
    let (_, value) = keys::split_pkeyopt(arg);
    let value = value.unwrap_or(arg);
    let _ = (
        keys::hex_bytes(value),
        keys::int_value(value),
        keys::uint_value(value),
        keys::signed_magnitude(value),
    );
}

/// Dotted text that reads as an identifier prints as itself, and encodes
/// to the same contents octets into a buffer as long as the text, which
/// also takes identifiers past `MAX_LEN`.
fn object_identifier(text: &str) -> Outcome {
    let mut buffer = vec![0; text.len()];
    let encoded = ObjectIdentifier::encode_dotted(text, &mut buffer)
        .ok()
        .and_then(|len| buffer.get(..len));
    match (encoded, ObjectIdentifier::from_str(text)) {
        (None, Err(_)) => Outcome::Rejected,
        (Some(contents), Err(_)) if contents.len() > ObjectIdentifier::MAX_LEN => Outcome::Accepted,
        (Some(contents), Ok(oid)) if contents == oid.as_bytes() && oid.to_string() == text => {
            Outcome::Accepted
        }
        _ => Outcome::Mismatch("an identifier reads, encodes, or prints otherwise".into()),
    }
}

/// Decimal and hexadecimal text: accepted exactly when it is a nonempty run
/// of the radix's digits, and read as the value the standard library reads
/// where that fits in 128 bits, and as the value its decimal form reads as
/// otherwise.
fn number(text: &str) -> Outcome {
    combine([10, 16].map(|radix| {
        let digits = !text.is_empty() && text.chars().all(|c| c.is_digit(radix));
        match Uint::from_str_radix_vartime(text, radix) {
            Err(_) if digits => {
                Outcome::Mismatch(format!("radix {radix} refuses a run of its digits"))
            }
            Err(_) => Outcome::Rejected,
            Ok(_) if !digits => {
                Outcome::Mismatch(format!("radix {radix} takes text that is not its digits"))
            }
            Ok(value) => {
                let decimal = value.to_decimal_vartime();
                let expected = match u128::from_str_radix(text, radix) {
                    Ok(small) => small.to_string(),
                    Err(_) => Uint::from_str_radix_vartime(&decimal, 10)
                        .map(|again| again.to_decimal_vartime())
                        .unwrap_or_default(),
                };
                if decimal == expected {
                    Outcome::Accepted
                } else {
                    Outcome::Mismatch(format!("radix {radix} reads digits as another value"))
                }
            }
        }
    }))
}

/// `-nameopt` values, alone and in turn.
fn name_options(text: &str) {
    let _ = NameFlags::parse(text);
    let mut options = NameOptions::new();
    for item in text.split(' ') {
        let _ = options.push(item);
    }
    let _ = options.flags();
}

/// IPv4 and IPv6 text: an IPv4 address prints in dotted decimal that reads
/// as the same address.
fn ip_address(text: &str) -> Outcome {
    match IpAddress::parse(text) {
        None => Outcome::Rejected,
        Some(IpAddress::V6(_)) => Outcome::Accepted,
        Some(address @ IpAddress::V4([a, b, c, d])) => {
            let printed = format!("{a}.{b}.{c}.{d}");
            if IpAddress::parse(&printed) == Some(address) {
                Outcome::Accepted
            } else {
                Outcome::Mismatch("an IPv4 address prints as text that reads otherwise".into())
            }
        }
    }
}

/// Whether a registry that reads `text` as a value reads that value's name
/// as the same value.
fn named<T: PartialEq>(
    text: &str,
    from_name: fn(&str) -> Option<T>,
    name: fn(&T) -> &'static str,
) -> Outcome {
    let Some(value) = from_name(text) else {
        return Outcome::Rejected;
    };
    if from_name(name(&value)) == Some(value) {
        Outcome::Accepted
    } else {
        Outcome::Mismatch(format!(
            "{} reads a value whose name reads otherwise",
            core::any::type_name::<T>()
        ))
    }
}

/// Every registry of names, each name read back.
fn registries(text: &str) -> Outcome {
    let _ = (
        oxi_ssl_hash::x942kdf::KeyWrap::from_name(text),
        oxi_ssl_cms::KeyWrap::from_name(text),
        oxi_ssl_pkey::rsa::SaltLength::from_name(text),
        oxi_ssl_x509::name::object_by_name(text),
        oxi_ssl_pkcs::MlKeyFormat::parse_list(text),
    );
    combine([
        named(text, Purpose::from_name, |v| v.name()),
        named(text, oxi_ssl_hash::Algorithm::from_name, |v| v.name()),
        named(text, oxi_ssl_hash::Mac::from_name, |v| v.name()),
        named(text, oxi_ssl_hash::Kdf::from_name, |v| v.name()),
        named(text, oxi_ssl_pkcs::Pbes2Cipher::from_name, |v| v.name()),
        named(text, oxi_ssl_pkcs::Pbkdf2Prf::from_name, |v| v.name()),
        named(
            text,
            oxi_ssl_pkcs::pkcs12::Pkcs12PbeCipher::from_name,
            |v| v.name(),
        ),
        named(text, oxi_ssl_pkcs::MlKeyFormat::from_name, |v| v.name()),
        named(text, oxi_ssl_pkey::dh::Group::from_name, |v| v.name()),
        named(text, oxi_ssl_tls::NamedGroup::from_name, |v| v.name()),
        named(text, oxi_ssl_tls::SignatureScheme::from_name, |v| v.name()),
        named(text, oxi_ssl_tls::CipherSuite::from_name, |v| v.name()),
        named(text, oxi_ssl_tls::Tls12CipherSuite::from_name, |v| v.name()),
        named(text, oxi_ssl_tls::Tls12CipherSuite::from_name, |v| {
            v.openssl_name()
        }),
        named(text, oxi_ssl_cms::ContentCipher::from_name, |v| v.name()),
    ])
}

/// The arguments of every recorded CLI case, which hold the `-subj`
/// names, cipher strings, groups, `-nameopt` values, password sources,
/// numbers, and algorithm names the oracle was run with; and [`SEEDS`], for
/// the values no case gives.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    super::cli_commands::recorded_cases()
        .into_iter()
        .map(|(args, _)| args.join("\0").into_bytes())
        .chain(
            SEEDS
                .iter()
                .map(|seed| seed.replace(' ', "\0").into_bytes()),
        )
        .collect()
}

/// Command lines' worth of values, space-separated; each becomes a seed with
/// its words NUL-separated.
const SEEDS: [&str; 31] = [
    "/CN=example.com/O=Example\\/Org/C=US",
    "/C=GB/ST=London/L=London/O=Global+OU=IT/CN=www.example.org/emailAddress=a@b.c",
    "/DC=org/DC=example/UID=jdoe/serialNumber=1234/2.5.4.97=VATDE-123",
    "/CN=\\41\\42/OU=  spaced  /O=/C=XX",
    "MASK:0x2002 nombstr pkix utf8only default MASK:017",
    "-cipher ECDHE-ECDSA-AES128-GCM-SHA256:!aNULL:+RSA:@STRENGTH -tls1_2",
    "-ciphersuites TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256 -tls1_3",
    "-groups X25519MLKEM768:*X25519:?P-256:ffdhe2048 -curves P-384",
    "-sigalgs ed25519:ECDSA+SHA256:rsa_pss_rsae_sha256:mldsa65",
    "-min_protocol TLSv1.2 -max_protocol TLSv1.3 -no_tls1_3",
    "-psk 0123456789abcdef -psk_identity id -alpn h2,http/1.1 -no_ticket",
    "pass:secret env:HOME file:pass.txt fd:3 stdin pass",
    "localhost:4433 [::1]:443 127.0.0.1 :8080 example.com",
    "rsa_keygen_bits:2048 hexkey:00ff11 pad:-1 rsa_padding_mode:oaep 0x10",
    "RFC2253 oneline,-esc_msb multiline,space_eq sep_comma_plus_space,lname",
    "192.168.0.1 ::ffff:1.2.3.4 2001:db8::1 1.2.3 0:0:0:0:0:0:0:1",
    "1.2.840.113549.1.1.1 2.5.29.17 0.0 2.999.1 1.2.840.10045.3.1.7",
    "1.2.340282366920938463463374607431768211456 2.340282366920938463463374607431768211375 2.999999999999999999 1.3.1000000000000000000000000000000000000000000000000000000.7",
    "0 1 18446744073709551616 deadbeefcafebabe00112233445566778899aabbccddeeff 007",
    "SHA256 SHA3-512 SHAKE256 BLAKE2b512 MD5-SHA1 RIPEMD160",
    "HMAC KMAC128 CMAC GMAC SipHash Poly1305",
    "HKDF PBKDF2 SCRYPT ARGON2ID SSKDF X963KDF X942KDF-ASN1 KBKDF SSHKDF TLS1-PRF",
    "AES-128-WRAP AES-256-WRAP AES-192-WRAP id-aes128-wrap",
    "AES-256-CBC AES-128-GCM aes-192-cbc CHACHA20-POLY1305",
    "hmacWithSHA256 hmacWithSHA1 hmacWithSHA512",
    "PBE-SHA1-3DES PBE-SHA1-RC2-40 PBE-SHA1-2DES",
    "seed-priv,priv-only seed-only bare-seed oqskeypair",
    "ffdhe2048 ffdhe8192 modp_2048 dh_1024_160",
    "X25519 secp256r1 P-521 X25519MLKEM768 MLKEM1024 brainpoolP256r1",
    "rsa_pss_pss_sha512 ecdsa_secp384r1_sha384 ed448 mldsa87",
    "TLS_AES_256_GCM_SHA384 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA DHE-RSA-AES256-GCM-SHA384 digest max auto -1 sslserver",
];

#[cfg(test)]
mod tests {
    use super::{Outcome, run, seeds};

    #[test]
    fn every_seed_reads_and_none_mismatches() {
        for seed in seeds() {
            let outcome = run(&seed);
            assert!(
                !matches!(outcome, Outcome::Mismatch(_)),
                "{}: {outcome:?}",
                String::from_utf8_lossy(&seed)
            );
        }
    }

    #[test]
    fn a_subject_reads_back() {
        assert_eq!(run(b"/CN=a/O=b"), Outcome::Accepted);
    }
}
