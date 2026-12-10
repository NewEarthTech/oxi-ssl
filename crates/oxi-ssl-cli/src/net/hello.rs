//! What a client offered, read from its first ClientHello (RFC 9846
//! §4.2.1, RFC 5246 §7.4.1.2), which `s_server` prints: the cipher
//! suites, `signature_algorithms`, `supported_groups`, and
//! `ec_point_formats`. The TLS library takes the same bytes; this reader
//! only lists them, and passes over anything it does not follow.

use oxi_ssl::tls::{CipherSuite, NamedGroup, SignatureScheme, Tls12CipherSuite};

/// The ClientHello handshake type.
const CLIENT_HELLO: u8 = 1;
/// The handshake record type.
const HANDSHAKE: u8 = 22;

/// What a ClientHello offered, as code points.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Offer {
    /// The cipher suites.
    pub suites: Vec<u16>,
    /// `signature_algorithms`, if sent.
    pub sigalgs: Option<Vec<u16>>,
    /// `supported_groups`, if sent.
    pub groups: Option<Vec<u16>>,
    /// `ec_point_formats`, if sent.
    pub point_formats: Option<Vec<u8>>,
    /// Whether it offered a session to resume: a session ID or a
    /// `session_ticket` that is not empty.
    pub offers_session: bool,
    /// The host name of `server_name` (RFC 6066 §3), if sent.
    pub server_name: Option<Vec<u8>>,
}

/// Collects the first handshake message from the records a server reads.
#[derive(Debug, Default)]
pub struct Capture {
    message: Vec<u8>,
    done: bool,
}

impl Capture {
    /// Takes one whole record, as read.
    pub fn record(&mut self, record: &[u8]) {
        if self.done || record.first() != Some(&HANDSHAKE) {
            return;
        }
        self.message
            .extend_from_slice(record.get(5..).unwrap_or_default());
        if let Some(len) = self.message_len()
            && self.message.len() >= len
        {
            self.message.truncate(len);
            self.done = true;
        }
    }

    fn message_len(&self) -> Option<usize> {
        let header = self.message.get(..4)?;
        Some(
            4 + (usize::from(header[1]) << 16
                | usize::from(header[2]) << 8
                | usize::from(header[3])),
        )
    }

    /// The offer, once a whole ClientHello has come and parses.
    pub fn offer(&self) -> Option<Offer> {
        if !self.done || self.message.first() != Some(&CLIENT_HELLO) {
            return None;
        }
        parse(self.message.get(4..)?)
    }
}

/// A reader over a byte string that never reads past its end.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let taken = self.0.get(..len)?;
        self.0 = self.0.get(len..)?;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }
}

fn codes(list: &[u8]) -> Vec<u16> {
    list.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect()
}

/// The offer in a ClientHello's body.
pub fn parse(body: &[u8]) -> Option<Offer> {
    let mut hello = Bytes(body);
    hello.take(2 + 32)?;
    let session_id = hello.vec8()?;
    let suites = codes(hello.vec16()?);
    hello.vec8()?;
    let mut offer = Offer {
        suites,
        offers_session: !session_id.is_empty(),
        ..Offer::default()
    };
    let Some(extensions) = hello.vec16() else {
        return Some(offer);
    };
    let mut extensions = Bytes(extensions);
    while let (Some(kind), Some(data)) = (extensions.u16(), extensions.vec16()) {
        let mut data = Bytes(data);
        match kind {
            10 => offer.groups = data.vec16().map(codes),
            11 => offer.point_formats = data.vec8().map(<[u8]>::to_vec),
            13 => offer.sigalgs = data.vec16().map(codes),
            0 => offer.server_name = host_name(&mut data),
            35 => offer.offers_session |= !data.0.is_empty(),
            _ => {}
        }
    }
    Some(offer)
}

/// The first `host_name` of a `server_name` extension's list.
fn host_name(data: &mut Bytes<'_>) -> Option<Vec<u8>> {
    let mut list = Bytes(data.vec16()?);
    while let Some(kind) = list.u8() {
        let name = list.vec16()?;
        if kind == 0 {
            return Some(name.to_vec());
        }
    }
    None
}

/// A suite's name as the oracle prints it, if it has one.
pub fn suite_name(code: u16) -> Option<&'static str> {
    CipherSuite::from_code(code)
        .map(CipherSuite::name)
        .or_else(|| Tls12CipherSuite::from_code(code).map(Tls12CipherSuite::openssl_name))
}

/// A suite code in the client's list as `s_server -brief`'s `Client cipher
/// list` names it: a suite's name, or the renegotiation signalling value
/// (RFC 5746 §3.3), which OpenSSL's client sends in place of the extension
/// at security level 0.
pub fn offered_suite_name(code: u16) -> Option<&'static str> {
    match code {
        0x00ff => Some("TLS_EMPTY_RENEGOTIATION_INFO_SCSV"),
        0x5600 => Some("TLS_FALLBACK_SCSV"),
        _ => suite_name(code),
    }
}

/// The signature schemes of TLS 1.2 the registry does not have.
const OTHER_SIGALGS: [(u16, &str); 7] = [
    (0x0202, "dsa_sha1"),
    (0x0301, "rsa_pkcs1_sha224"),
    (0x0302, "dsa_sha224"),
    (0x0303, "ecdsa_sha224"),
    (0x0402, "dsa_sha256"),
    (0x0502, "dsa_sha384"),
    (0x0602, "dsa_sha512"),
];

/// A signature scheme's name as the oracle prints it, if it has one.
pub fn sigalg_name(code: u16) -> Option<&'static str> {
    SignatureScheme::from_code(code)
        .map(SignatureScheme::name)
        .or_else(|| {
            OTHER_SIGALGS
                .iter()
                .find(|(known, _)| *known == code)
                .map(|(_, name)| *name)
        })
}

/// The groups of TLS 1.2 the oracle names and the library does not have
/// (RFC 7027 §2).
const OTHER_GROUPS: [(u16, &str); 3] = [
    (26, "brainpoolP256r1"),
    (27, "brainpoolP384r1"),
    (28, "brainpoolP512r1"),
];

/// A group's name as the oracle prints it, if it has one.
pub fn group_name(code: u16) -> Option<&'static str> {
    NamedGroup::from_code(code)
        .map(NamedGroup::name)
        .or_else(|| {
            OTHER_GROUPS
                .iter()
                .find(|(known, _)| *known == code)
                .map(|(_, name)| *name)
        })
}

/// A client's list as the oracle prints it, joined with `:`: each code
/// point by name, and one with no name, such as a GREASE value (RFC 8701),
/// as `0x5A5A` for a suite or a scheme and as `NID N` for a group, with N
/// the code point above 2^24, as OpenSSL numbers a group it does not know.
pub fn listed(codes: &[u16], kind: Listed) -> String {
    let name = match kind {
        Listed::Suites => offered_suite_name,
        Listed::Sigalgs => sigalg_name,
        Listed::Groups => group_name,
    };
    codes
        .iter()
        .map(|&code| match (name(code), kind) {
            (Some(name), _) => name.to_string(),
            (None, Listed::Groups) => format!("NID {}", 0x0100_0000 | u32::from(code)),
            (None, _) => format!("0x{code:04X}"),
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// What a list [`listed`] prints holds.
#[derive(Clone, Copy, Debug)]
pub enum Listed {
    /// Cipher suites.
    Suites,
    /// Signature schemes.
    Sigalgs,
    /// Groups.
    Groups,
}

/// A list of code points by name, joined with `:`, those with no name
/// left out.
pub fn names(codes: &[u16], name: fn(u16) -> Option<&'static str>) -> String {
    codes
        .iter()
        .filter_map(|&code| name(code))
        .collect::<Vec<_>>()
        .join(":")
}

/// A point format's name.
pub fn point_format_name(format: u8) -> &'static str {
    match format {
        0 => "uncompressed",
        1 => "ansiX962_compressed_prime",
        _ => "ansiX962_compressed_char2",
    }
}

#[cfg(test)]
mod tests {
    use super::{Capture, parse};

    /// A ClientHello body: version, random, no session ID, two suites, the
    /// null compression method, and `supported_groups`.
    fn hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend([0, 4, 0x13, 0x01, 0xc0, 0x2b]);
        body.extend([1, 0]);
        body.extend([0, 8, 0, 10, 0, 4, 0, 2, 0, 0x1d]);
        body
    }

    #[test]
    fn groups_print_by_name_or_number_as_the_oracle_prints_them() {
        assert_eq!(
            super::listed(&[23, 26, 28, 0x0a0a], super::Listed::Groups),
            "secp256r1:brainpoolP256r1:brainpoolP512r1:NID 16779786"
        );
    }

    #[test]
    fn a_hello_lists_its_suites_and_groups() {
        let offer = parse(&hello());
        assert_eq!(
            offer.as_ref().map(|o| o.suites.clone()),
            Some(vec![0x1301, 0xc02b])
        );
        assert_eq!(offer.and_then(|o| o.groups), Some(vec![0x1d]));
    }

    #[test]
    fn a_hello_split_across_records_is_put_back_together() {
        let body = hello();
        let mut message = vec![1, 0, 0, u8::try_from(body.len()).unwrap_or(0)];
        message.extend(&body);
        let (first, second) = message.split_at(10);
        let mut capture = Capture::default();
        capture.record(&[[22, 3, 1, 0, 10].as_slice(), first].concat());
        assert_eq!(capture.offer(), None);
        capture.record(&[[22, 3, 1, 0, 0].as_slice(), second].concat());
        assert_eq!(capture.offer().map(|o| o.suites.len()), Some(2));
    }

    #[test]
    fn records_of_other_types_are_passed_over() {
        let body = hello();
        let mut message = vec![1, 0, 0, u8::try_from(body.len()).unwrap_or(0)];
        message.extend(&body);
        let mut capture = Capture::default();
        // A change_cipher_spec record and an alert before the hello.
        capture.record(&[20, 3, 3, 0, 1, 1]);
        capture.record(&[21, 3, 3, 0, 2, 1, 0]);
        capture.record(&[[22, 3, 1, 0, 0].as_slice(), &message].concat());
        assert_eq!(
            capture.offer().map(|o| o.suites),
            Some(vec![0x1301, 0xc02b])
        );
    }

    #[test]
    fn truncated_hellos_give_nothing() {
        let body = hello();
        for len in 0..36 {
            assert_eq!(parse(&body[..len]), None, "{len}");
        }
    }
}
