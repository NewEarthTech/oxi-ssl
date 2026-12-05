//! Service identity (RFC 9525): checking that the target certificate names
//! the host, IP address, or email address the caller expects.
//!
//! Only subjectAltName entries are presented identifiers. RFC 9525 removed
//! the CN-ID, so the subject's commonName never matches, where OpenSSL reads
//! it when a certificate has no DNS name.

use alloc::string::String;
use alloc::vec::Vec;

use crate::verify::error::VerifyErrorKind;
use crate::{Error, GeneralName, SubjectAltName};

/// The type-id of an SmtpUTF8Mailbox otherName (RFC 9598).
pub(crate) const SMTP_UTF8_MAILBOX: oxi_ssl_asn1::ObjectIdentifier =
    oxi_ssl_asn1::ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.8.9");

/// An IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpAddress {
    /// IPv4: four octets.
    V4([u8; 4]),
    /// IPv6: sixteen octets.
    V6([u8; 16]),
}

impl IpAddress {
    /// Parses an IPv4 address in dotted decimal (four decimal octets, no
    /// leading zeros, as RFC 3986's IPv4address) or an IPv6 address in the
    /// text forms of RFC 4291 section 2.2, a trailing dotted IPv4 part
    /// included. Zone identifiers are refused.
    ///
    /// ```
    /// use oxi_ssl_x509::IpAddress;
    ///
    /// assert_eq!(IpAddress::parse("127.0.0.1"), Some(IpAddress::V4([127, 0, 0, 1])));
    /// assert_eq!(IpAddress::parse("127.1"), None);
    /// let mut loopback = [0; 16];
    /// loopback[15] = 1;
    /// assert_eq!(IpAddress::parse("::1"), Some(IpAddress::V6(loopback)));
    /// assert_eq!(IpAddress::parse("0:0:0:0:0:0:0:1"), Some(IpAddress::V6(loopback)));
    /// ```
    pub fn parse(text: &str) -> Option<Self> {
        if text.contains(':') {
            parse_v6(text).map(Self::V6)
        } else {
            parse_v4(text).map(Self::V4)
        }
    }

    /// The octets, in network order.
    pub fn octets(&self) -> &[u8] {
        match self {
            Self::V4(octets) => octets,
            Self::V6(octets) => octets,
        }
    }
}

fn parse_v4(text: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        let leading_zero = part.len() > 1 && part.starts_with('0');
        if part.is_empty() || part.len() > 3 || leading_zero {
            return None;
        }
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    parts.next().is_none().then_some(octets)
}

fn parse_v6(text: &str) -> Option<[u8; 16]> {
    let (head, tail) = match text.split_once("::") {
        Some((head, tail)) => (head, Some(tail)),
        None => (text, None),
    };
    let head_groups = groups(head)?;
    let tail_groups = match tail {
        Some(tail) => groups(tail)?,
        None => Vec::new(),
    };
    let total = head_groups.len() + tail_groups.len();
    let fits = match tail {
        Some(_) => total < 8,
        None => total == 8,
    };
    if !fits {
        return None;
    }
    let mut words = [0u16; 8];
    for (slot, word) in words.iter_mut().zip(&head_groups) {
        *slot = *word;
    }
    let start = 8 - tail_groups.len();
    for (slot, word) in words.iter_mut().skip(start).zip(&tail_groups) {
        *slot = *word;
    }
    let mut octets = [0u8; 16];
    for (pair, word) in octets.as_chunks_mut::<2>().0.iter_mut().zip(words) {
        *pair = word.to_be_bytes();
    }
    Some(octets)
}

/// The 16-bit groups of one side of `::`, a final dotted IPv4 part counting
/// as two groups.
fn groups(text: &str) -> Option<Vec<u16>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = text.split(':').collect();
    let mut words = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let last = index + 1 == parts.len();
        if last && part.contains('.') {
            let [a, b, c, d] = parse_v4(part)?;
            words.push(u16::from_be_bytes([a, b]));
            words.push(u16::from_be_bytes([c, d]));
        } else {
            let hex = |c: u8| c.is_ascii_hexdigit();
            if part.is_empty() || part.len() > 4 || !part.bytes().all(hex) {
                return None;
            }
            words.push(u16::from_str_radix(part, 16).ok()?);
        }
    }
    Some(words)
}

/// What the caller expects the target to be (RFC 9525 section 6.1): a
/// DNS-ID, an IP-ID, or an email address (RFC 8398).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReferenceIdentity {
    /// A host name, held lowercase in A-labels, without a trailing dot.
    Dns(String),
    /// An IP address.
    Ip(IpAddress),
    /// An email address: the local part as given and the domain lowercase
    /// in A-labels.
    Email {
        /// The local part, compared octet for octet.
        local: String,
        /// The domain, compared as a host name.
        domain: String,
    },
}

impl ReferenceIdentity {
    /// A DNS-ID. U-labels are converted to A-labels (lowercased, then
    /// Punycode, RFC 3492); a final dot is dropped. No Unicode
    /// normalization or IDNA2008 validity table is applied.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for an empty name or label, a label over 63
    /// octets, a name over 253, or a character that is not a letter, digit,
    /// hyphen, or underscore in an ASCII label.
    ///
    /// ```
    /// use oxi_ssl_x509::ReferenceIdentity;
    ///
    /// let name = ReferenceIdentity::dns("Bücher.Example.")?;
    /// assert_eq!(name, ReferenceIdentity::Dns("xn--bcher-kva.example".into()));
    /// # Ok::<(), oxi_ssl_x509::Error>(())
    /// ```
    pub fn dns(text: &str) -> Result<Self, Error> {
        to_a_labels(text).map(Self::Dns).ok_or(Error::InvalidValue)
    }

    /// An IP-ID, from the text forms [`IpAddress::parse`] reads.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] when the text is not an IP address.
    pub fn ip(text: &str) -> Result<Self, Error> {
        IpAddress::parse(text)
            .map(Self::Ip)
            .ok_or(Error::InvalidValue)
    }

    /// An email address `local@domain`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] when there is no `@`, the local part is
    /// empty, or the domain is not a host name [`ReferenceIdentity::dns`]
    /// reads.
    pub fn email(text: &str) -> Result<Self, Error> {
        let (local, domain) = text.rsplit_once('@').ok_or(Error::InvalidValue)?;
        if local.is_empty() {
            return Err(Error::InvalidValue);
        }
        let domain = to_a_labels(domain).ok_or(Error::InvalidValue)?;
        Ok(Self::Email {
            local: local.into(),
            domain,
        })
    }

    /// Whether a subjectAltName entry of the target presents this identity.
    pub(crate) fn matches(&self, san: Option<&SubjectAltName>) -> bool {
        let Some(san) = san else {
            return false;
        };
        san.0.iter().any(|name| match (self, name) {
            (Self::Dns(reference), GeneralName::DnsName(presented)) => {
                dns_id_matches(reference, presented)
            }
            (Self::Ip(reference), GeneralName::IpAddress(presented)) => {
                reference.octets() == presented.as_slice()
            }
            (Self::Email { local, domain }, GeneralName::Rfc822Name(presented)) => {
                mailbox_matches(local, domain, presented)
            }
            (Self::Email { local, domain }, GeneralName::OtherName { type_id, value })
                if *type_id == SMTP_UTF8_MAILBOX =>
            {
                utf8_mailbox(value)
                    .is_some_and(|presented| mailbox_matches(local, domain, &presented))
            }
            _ => false,
        })
    }

    /// The failure when nothing matches.
    pub(crate) fn mismatch(&self) -> VerifyErrorKind {
        match self {
            Self::Dns(_) => VerifyErrorKind::HostnameMismatch,
            Self::Ip(_) => VerifyErrorKind::IpAddressMismatch,
            Self::Email { .. } => VerifyErrorKind::EmailMismatch,
        }
    }
}

/// The text of an SmtpUTF8Mailbox value: a UTF8String.
pub(crate) fn utf8_mailbox(value: &crate::Any) -> Option<String> {
    if value.tag() != oxi_ssl_asn1::Tag::UTF8_STRING {
        return None;
    }
    core::str::from_utf8(value.contents())
        .ok()
        .map(String::from)
}

fn mailbox_matches(local: &str, domain: &str, presented: &str) -> bool {
    let Some((presented_local, presented_domain)) = presented.rsplit_once('@') else {
        return false;
    };
    presented_local == local && to_a_labels(presented_domain).is_some_and(|d| d == domain)
}

/// RFC 9525 section 6.3: label by label, ASCII case-insensitive, with a
/// presented wildcard only as the whole leftmost label, matching one label.
/// A presented name with a final dot is not in preferred name syntax and
/// matches nothing, as in OpenSSL 4.1.1. A wildcard over a single label
/// (`*.com`, or `*` alone) matches nothing:
/// RFC 9525 section 7.1 leaves public-suffix wildcards to the client, and
/// OpenSSL 4.1.1 refuses these two.
fn dns_id_matches(reference: &str, presented: &str) -> bool {
    let presented_labels: Vec<&str> = presented.split('.').collect();
    let reference_labels: Vec<&str> = reference.split('.').collect();
    if presented_labels.iter().any(|label| label.is_empty())
        || presented_labels.len() != reference_labels.len()
    {
        return false;
    }
    let stars = presented.matches('*').count();
    let wildcard = presented_labels.first() == Some(&"*");
    if stars > 1 || (stars == 1 && (!wildcard || presented_labels.len() < 3)) {
        return false;
    }
    presented_labels
        .iter()
        .zip(&reference_labels)
        .enumerate()
        .all(|(index, (presented, reference))| {
            (index == 0 && wildcard) || presented.eq_ignore_ascii_case(reference)
        })
}

/// A host name in lowercase A-labels without a final dot, or `None` when it
/// is not a host name.
pub(crate) fn to_a_labels(text: &str) -> Option<String> {
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    for (index, label) in text.split('.').enumerate() {
        if index > 0 {
            out.push('.');
        }
        if label.is_empty() {
            return None;
        }
        if label.is_ascii() {
            let allowed = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
            if !label.bytes().all(allowed) {
                return None;
            }
            out.extend(label.chars().map(|c| c.to_ascii_lowercase()));
        } else {
            let lower: Vec<u32> = label
                .chars()
                .flat_map(char::to_lowercase)
                .map(u32::from)
                .collect();
            out.push_str("xn--");
            out.push_str(&punycode(&lower)?);
        }
        let label_len = out.len() - out.rfind('.').map_or(0, |dot| dot + 1);
        if label_len > 63 {
            return None;
        }
    }
    (out.len() <= 253).then_some(out)
}

/// RFC 3492 section 6.3: the Punycode encoding of a label's code points.
fn punycode(input: &[u32]) -> Option<String> {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    let mut output: String = input
        .iter()
        .filter_map(|&c| char::from_u32(c).filter(char::is_ascii))
        .collect();
    let basic = u32::try_from(output.len()).ok()?;
    if basic > 0 {
        output.push('-');
    }
    let total = u32::try_from(input.len()).ok()?;
    let mut n: u32 = 128;
    let mut delta: u32 = 0;
    let mut bias: u32 = 72;
    let mut handled = basic;
    while handled < total {
        let m = input.iter().copied().filter(|&c| c >= n).min()?;
        delta = delta.checked_add((m - n).checked_mul(handled + 1)?)?;
        n = m;
        for &c in input {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        T_MIN
                    } else if k >= bias + T_MAX {
                        T_MAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(digit(t + (q - t) % (BASE - t))?);
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit(q)?);
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(output)
}

fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points.max(1);
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + ((BASE - T_MIN + 1) * delta) / (delta + SKEW)
}

fn digit(value: u32) -> Option<char> {
    let byte = u8::try_from(value).ok()?;
    match byte {
        0..=25 => Some(char::from(b'a' + byte)),
        26..=35 => Some(char::from(b'0' + byte - 26)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{IpAddress, dns_id_matches, to_a_labels};

    #[test]
    fn punycode_matches_rfc_3492_examples() {
        assert_eq!(to_a_labels("bücher").as_deref(), Some("xn--bcher-kva"));
        assert_eq!(
            to_a_labels("münchen.de").as_deref(),
            Some("xn--mnchen-3ya.de")
        );
        assert_eq!(to_a_labels("例え").as_deref(), Some("xn--r8jz45g"));
    }

    #[test]
    fn wildcard_is_only_the_whole_leftmost_label() {
        assert!(dns_id_matches("a.example.com", "*.example.com"));
        assert!(!dns_id_matches("a.b.example.com", "*.example.com"));
        assert!(!dns_id_matches("example.com", "*.example.com"));
        assert!(!dns_id_matches("foo.example.com", "f*.example.com"));
        assert!(!dns_id_matches("a.b.example.com", "a.*.example.com"));
        assert!(!dns_id_matches("a.b.example.com", "*.*.example.com"));
        assert!(dns_id_matches("www.example.com", "WWW.Example.COM"));
        assert!(!dns_id_matches("www.example.com", "www.example.com."));
        assert!(!dns_id_matches("example.com", "*.com"));
        assert!(!dns_id_matches("com", "*"));
    }

    #[test]
    fn ipv6_text_forms_parse_to_the_same_octets() {
        let forms = [
            "::ffff:127.0.0.1",
            "0:0:0:0:0:ffff:7f00:1",
            "::FFFF:7F00:0001",
        ];
        let parsed: Vec<_> = forms.iter().map(|form| IpAddress::parse(form)).collect();
        assert!(parsed.iter().all(|ip| ip.is_some() && *ip == parsed[0]));
        assert_eq!(IpAddress::parse("1::2::3"), None);
        assert_eq!(IpAddress::parse("1:2:3:4:5:6:7:8:9"), None);
        assert_eq!(IpAddress::parse("fe80::1%eth0"), None);
        assert_eq!(IpAddress::parse("01.2.3.4"), None);
    }
}
