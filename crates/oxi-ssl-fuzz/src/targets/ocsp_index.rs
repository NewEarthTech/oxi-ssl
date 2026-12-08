//! The certificate status index `ocsp -index` reads
//! (`oxi_ssl_cli::commands::ocsp::index`): the file read whole, then every
//! line's serial number written in upper-case hex asked about as a request
//! asks, which reads its revocation field: the date with or without a zone,
//! the reason, the hold instruction, and the compromise time.
//!
//! The seeds are the fixtures' indexes and the hand-made lines under
//! `corpus/ocsp-index/`.

use std::sync::OnceLock;

use oxi_ssl_asn1::Integer;
use oxi_ssl_cli::commands::ocsp::index::{Index, Lookup};
use oxi_ssl_ocsp::StatusSource;
use oxi_ssl_x509::{Certificate, SerialNumber};

use super::Outcome;

fn ca() -> Option<&'static Certificate> {
    static CA: OnceLock<Option<Certificate>> = OnceLock::new();
    CA.get_or_init(|| {
        Certificate::from_pem(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxi-ssl-conformance/vectors/oracle/4.1.1/ocsp/certs/ca.pem"
        )))
        .ok()
    })
    .as_ref()
}

/// The serial number upper-case hex digits name, as a request carries it.
fn serial(digits: &[u8]) -> Option<SerialNumber> {
    let hex = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let nibbles: Vec<u8> = digits
        .iter()
        .map(|&byte| hex(byte))
        .collect::<Option<_>>()?;
    let mut bytes = vec![0];
    if nibbles.len() % 2 == 1 {
        bytes.push(nibbles[0]);
    }
    for pair in nibbles[nibbles.len() % 2..].chunks(2) {
        bytes.push(pair[0] << 4 | pair[1]);
    }
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .map_or(bytes.len() - 1, |first| {
            if bytes[first] & 0x80 == 0 {
                first
            } else {
                first - 1
            }
        });
    Some(SerialNumber::from_integer(
        Integer::new(&bytes[start..]).ok()?,
    ))
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Ok(index) = Index::parse(input) else {
        return Outcome::Rejected;
    };
    let Some(ca) = ca() else {
        return Outcome::Mismatch("the fixture CA does not load".into());
    };
    for line in input.split(|&byte| byte == b'\n') {
        let Some(serial) = line.split(|&byte| byte == b'\t').nth(3).and_then(serial) else {
            continue;
        };
        let lookup = Lookup::new(&index);
        let _ = lookup.status(ca, &serial);
        let _ = lookup.into_notes();
    }
    Outcome::Accepted
}
