//! Name constraints (RFC 5280 sections 4.2.1.10 and 6.1.3 (b) and (c),
//! with RFC 9598 for SmtpUTF8Mailbox names).
//!
//! A certificate's names and each CA's subtrees are prepared once, case
//! folded, final dots dropped and directory names canonicalized RDN by RDN,
//! so a comparison allocates nothing. Each name is checked against each
//! CA's subtrees: it must fall in one of that CA's permitted subtrees of its
//! form, when the CA has any of that form, and in none of its excluded ones.
//! That is the intersection and union of section 6.1.4 (g) without computing
//! them. Every comparison is paid from the verification's budget.

use alloc::string::String;
use alloc::vec::Vec;

use crate::verify::error::VerifyErrorKind;
use crate::verify::identity::{SMTP_UTF8_MAILBOX, to_a_labels, utf8_mailbox};
use crate::verify::names::canonical_rdns;
use crate::verify::work::{Budget, COMPARISON};
use crate::{AttributeValue, GeneralName, Name, NameConstraints, SubjectAltName};

/// The GeneralName forms, by tag number.
const FORMS: usize = 9;

/// OpenSSL's limit on checking one certificate against one name constraints
/// extension: past 2^20 pairs of a name (each subjectAltName entry, and the
/// subject) and a subtree, both oracles fail with error 1
/// (docs/research/x509-oracle.md).
const MAX_PAIRS_PER_EXTENSION: usize = 1 << 20;

/// A certificate's names, in the forms constraints compare them in.
#[derive(Debug)]
pub(crate) struct Names {
    names: Vec<Subject>,
    alt_names: usize,
    /// The subject holds an emailAddress that is not an IA5String, which
    /// both oracles refuse under any name constraint (error 53).
    email_attribute_not_ia5: bool,
}

/// One name. `None` marks a malformed one, an error only when a subtree of
/// its form is compared with it.
#[derive(Debug)]
enum Subject {
    Directory(Vec<Vec<u8>>),
    Dns(Option<String>),
    Email(Option<Mailbox>),
    Ip(Vec<u8>),
    Uri(Option<String>),
    /// A form oxi-ssl does not constrain, by GeneralName tag number.
    Other(usize),
}

#[derive(Debug)]
struct Mailbox {
    local: String,
    domain: String,
}

/// One CA's subtrees, by form. `None` marks a malformed base, an error
/// only when a name of its form is compared with it.
#[derive(Debug)]
pub(crate) struct Subtrees {
    permitted: [Vec<Base>; FORMS],
    excluded: [Vec<Base>; FORMS],
    count: usize,
}

#[derive(Debug)]
enum Base {
    Directory(Vec<Vec<u8>>),
    /// Lowercase without a final dot; empty matches every name.
    Dns(Option<String>),
    Email(Option<EmailBase>),
    Ip(Option<(Vec<u8>, Vec<u8>)>),
    /// Lowercase without a final dot.
    Uri(String),
    /// A form oxi-ssl does not process.
    Unsupported,
}

#[derive(Debug)]
enum EmailBase {
    Mailbox(Mailbox),
    Any,
    Host(String),
    Below(String),
}

/// The tag number of a GeneralName's form; an SmtpUTF8Mailbox otherName is
/// an email address (RFC 9598).
fn form_of(name: &GeneralName) -> usize {
    match name {
        GeneralName::OtherName { type_id, .. } if *type_id == SMTP_UTF8_MAILBOX => 1,
        GeneralName::OtherName { .. } => 0,
        GeneralName::Rfc822Name(_) => 1,
        GeneralName::DnsName(_) => 2,
        GeneralName::X400Address(_) => 3,
        GeneralName::DirectoryName(_) => 4,
        GeneralName::EdiPartyName(_) => 5,
        GeneralName::Uri(_) => 6,
        GeneralName::IpAddress(_) => 7,
        GeneralName::RegisteredId(_) => 8,
    }
}

impl Subject {
    fn form(&self) -> usize {
        match self {
            Self::Directory(_) => 4,
            Self::Dns(_) => 2,
            Self::Email(_) => 1,
            Self::Ip(_) => 7,
            Self::Uri(_) => 6,
            Self::Other(form) => *form,
        }
    }
}

impl Names {
    /// The names a certificate is constrained on: its subject (when not
    /// empty), each emailAddress attribute of it, and its subjectAltName
    /// entries.
    pub(crate) fn new(subject: &Name, san: Option<&SubjectAltName>) -> Self {
        let mut names = Vec::new();
        if !subject.is_empty() {
            names.push(Subject::Directory(canonical_rdns(subject)));
        }
        let mut email_attribute_not_ia5 = false;
        for attribute in subject.attributes() {
            if *attribute.oid() == crate::name::attribute::EMAIL_ADDRESS {
                match attribute.value() {
                    AttributeValue::Ia5(text) => names.push(Subject::Email(mailbox(text))),
                    _ => email_attribute_not_ia5 = true,
                }
            }
        }
        let alt = san.map(|san| san.0.as_slice()).unwrap_or_default();
        for name in alt {
            names.push(match name {
                GeneralName::DnsName(text) => Subject::Dns(dns_name(text)),
                GeneralName::Rfc822Name(text) => Subject::Email(mailbox(text)),
                GeneralName::IpAddress(octets) => Subject::Ip(octets.clone()),
                GeneralName::DirectoryName(name) => Subject::Directory(canonical_rdns(name)),
                GeneralName::Uri(text) => Subject::Uri(uri_host(text)),
                GeneralName::OtherName { type_id, value } if *type_id == SMTP_UTF8_MAILBOX => {
                    match utf8_mailbox(value) {
                        Some(text) => Subject::Email(mailbox(&text)),
                        None => Subject::Other(0),
                    }
                }
                other => Subject::Other(form_of(other)),
            });
        }
        Self {
            names,
            alt_names: alt.len(),
            email_attribute_not_ia5,
        }
    }
}

impl Subtrees {
    pub(crate) fn new(constraints: &NameConstraints) -> Self {
        let mut permitted: [Vec<Base>; FORMS] = Default::default();
        let mut excluded: [Vec<Base>; FORMS] = Default::default();
        for (list, into) in [
            (&constraints.permitted, &mut permitted),
            (&constraints.excluded, &mut excluded),
        ] {
            for subtree in list {
                if let Some(slot) = into.get_mut(form_of(&subtree.base)) {
                    slot.push(base(&subtree.base));
                }
            }
        }
        Self {
            permitted,
            excluded,
            count: constraints.permitted.len() + constraints.excluded.len(),
        }
    }
}

fn base(name: &GeneralName) -> Base {
    match name {
        GeneralName::DirectoryName(name) => Base::Directory(canonical_rdns(name)),
        GeneralName::DnsName(text) => Base::Dns(dns_base(text)),
        GeneralName::Rfc822Name(text) => Base::Email(email_base(text)),
        GeneralName::IpAddress(octets) => {
            Base::Ip((octets.len() == 8 || octets.len() == 32).then(|| {
                let (address, mask) = octets.split_at(octets.len() / 2);
                (address.to_vec(), mask.to_vec())
            }))
        }
        GeneralName::Uri(text) => {
            let text = text.strip_suffix('.').unwrap_or(text);
            Base::Uri(text.to_ascii_lowercase())
        }
        _ => Base::Unsupported,
    }
}

/// Checks a certificate's names against the subtrees of each CA above it,
/// and gives the first failure. A name constraints extension that would
/// take more than OpenSSL's limit of comparisons, and a budget that runs
/// out, both give [`VerifyErrorKind::WorkLimitExceeded`].
pub(crate) fn check(
    names: &Names,
    constraints: &[&Subtrees],
    budget: &mut Budget,
) -> Result<(), VerifyErrorKind> {
    if constraints.is_empty() {
        return Ok(());
    }
    if names.email_attribute_not_ia5 {
        return Err(VerifyErrorKind::UnsupportedNameSyntax);
    }
    for set in constraints {
        if (names.alt_names + 1).saturating_mul(set.count) > MAX_PAIRS_PER_EXTENSION {
            return Err(VerifyErrorKind::WorkLimitExceeded);
        }
        for name in &names.names {
            let form = name.form();
            let permitted = set.permitted.get(form).map_or(&[][..], Vec::as_slice);
            let excluded = set.excluded.get(form).map_or(&[][..], Vec::as_slice);
            let pairs = u64::try_from(permitted.len() + excluded.len()).unwrap_or(u64::MAX);
            budget
                .spend(pairs.saturating_mul(COMPARISON))
                .map_err(|_| VerifyErrorKind::WorkLimitExceeded)?;
            if !permitted.is_empty() {
                let mut inside = false;
                for subtree in permitted {
                    if within(name, subtree, false)? {
                        inside = true;
                        break;
                    }
                }
                if !inside {
                    return Err(VerifyErrorKind::PermittedViolation);
                }
            }
            for subtree in excluded {
                if within(name, subtree, true)? {
                    return Err(VerifyErrorKind::ExcludedViolation);
                }
            }
        }
    }
    Ok(())
}

/// Whether `name` falls in `base`. For an excluded subtree a wildcard DNS
/// name counts as inside when any name it matches is, and an IPv4-mapped
/// IPv6 address is inside an IPv4 subtree that holds its IPv4 address
/// (RFC 4291 section 2.5.5.2: it names that IPv4 host).
fn within(name: &Subject, base: &Base, excluded: bool) -> Result<bool, VerifyErrorKind> {
    match (name, base) {
        (Subject::Directory(name), Base::Directory(base)) => {
            Ok(base.len() <= name.len() && base.iter().zip(name).all(|(b, n)| b == n))
        }
        (Subject::Dns(name), Base::Dns(base)) => {
            dns_within(name.as_deref(), base.as_deref(), excluded)
        }
        (Subject::Email(name), Base::Email(base)) => email_within(name.as_ref(), base.as_ref()),
        (Subject::Ip(name), Base::Ip(base)) => ip_within(name, base.as_ref(), excluded),
        (Subject::Uri(name), Base::Uri(base)) => uri_within(name.as_deref(), base),
        _ => Err(VerifyErrorKind::UnsupportedConstraintType),
    }
}

/// A DNS name, lowercase without a final dot, or `None` when it is empty
/// or has an empty label.
fn dns_name(text: &str) -> Option<String> {
    let text = text.strip_suffix('.').unwrap_or(text);
    (!text.is_empty() && !text.split('.').any(str::is_empty)).then(|| text.to_ascii_lowercase())
}

/// A DNS subtree, lowercase without a final dot, or `None` when a label
/// other than a leading dot's is empty.
fn dns_base(text: &str) -> Option<String> {
    let base = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    let malformed = !base.is_empty()
        && base
            .split('.')
            .skip(usize::from(base.starts_with('.')))
            .any(str::is_empty);
    (!malformed).then_some(base)
}

/// A DNS name is in `base` when it is `base` or ends in `.base` (section
/// 4.2.1.10: labels added on the left). A base with a leading dot admits
/// only names below it.
fn dns_within(
    name: Option<&str>,
    base: Option<&str>,
    excluded: bool,
) -> Result<bool, VerifyErrorKind> {
    let name = name.ok_or(VerifyErrorKind::UnsupportedNameSyntax)?;
    let base = base.ok_or(VerifyErrorKind::UnsupportedConstraintSyntax)?;
    if base.is_empty() || suffix_within(name, base) {
        return Ok(true);
    }
    // `*.S` matches every `l.S`; it overlaps an excluded `l.S` itself.
    if excluded && let Some(rest) = name.strip_prefix("*.") {
        let base = base.strip_prefix('.').unwrap_or(base);
        return Ok(base
            .split_once('.')
            .is_some_and(|(label, parent)| !label.is_empty() && parent == rest));
    }
    Ok(false)
}

fn suffix_within(name: &str, base: &str) -> bool {
    if let Some(below) = base.strip_prefix('.') {
        return name.len() > base.len() && name.ends_with(base) && !below.is_empty();
    }
    name == base
        || (name.len() > base.len()
            && name.ends_with(base)
            && name.as_bytes().get(name.len() - base.len() - 1) == Some(&b'.'))
}

/// An email address split at its last `@`, the domain in lowercase
/// A-labels, or `None` when the local part is not one RFC 5321 section
/// 4.1.2 allows (empty, or an `@` outside a quoted string) or the domain is
/// not a host name.
fn mailbox(text: &str) -> Option<Mailbox> {
    let (local, domain) = text.rsplit_once('@')?;
    let quoted = local.len() >= 2 && local.starts_with('"') && local.ends_with('"');
    if local.is_empty() || (!quoted && local.contains('@')) {
        return None;
    }
    Some(Mailbox {
        local: local.into(),
        domain: to_a_labels(domain)?,
    })
}

/// A mailbox (`a@example.com`, the local part octet for octet), every
/// address (empty), a host (`example.com`, every mailbox at it), or a
/// domain (`.example.com`, every mailbox at a host below it), the domains
/// in lowercase A-labels; `None` when a domain is not a host name.
fn email_base(text: &str) -> Option<EmailBase> {
    if let Some((local, domain)) = text.rsplit_once('@') {
        return Some(EmailBase::Mailbox(Mailbox {
            local: local.into(),
            domain: to_a_labels(domain)?,
        }));
    }
    if text.is_empty() {
        return Some(EmailBase::Any);
    }
    match text.strip_prefix('.') {
        Some(below) => to_a_labels(below).map(EmailBase::Below),
        None => to_a_labels(text).map(EmailBase::Host),
    }
}

fn email_within(name: Option<&Mailbox>, base: Option<&EmailBase>) -> Result<bool, VerifyErrorKind> {
    let name = name.ok_or(VerifyErrorKind::UnsupportedNameSyntax)?;
    let base = base.ok_or(VerifyErrorKind::UnsupportedConstraintSyntax)?;
    Ok(match base {
        EmailBase::Mailbox(base) => base.local == name.local && base.domain == name.domain,
        EmailBase::Any => true,
        EmailBase::Host(host) => name.domain == *host,
        EmailBase::Below(below) => {
            let domain = &name.domain;
            domain.len() > below.len()
                && domain.ends_with(below.as_str())
                && domain.as_bytes().get(domain.len() - below.len() - 1) == Some(&b'.')
        }
    })
}

/// The IPv4 address an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) names.
fn mapped_v4(name: &[u8]) -> Option<&[u8]> {
    let (prefix, v4) = name.split_at_checked(12)?;
    (*prefix == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]).then_some(v4)
}

/// An address against an address and a mask of the same family.
fn ip_within(
    name: &[u8],
    base: Option<&(Vec<u8>, Vec<u8>)>,
    excluded: bool,
) -> Result<bool, VerifyErrorKind> {
    let (address, mask) = base.ok_or(VerifyErrorKind::UnsupportedConstraintSyntax)?;
    if name.len() != 4 && name.len() != 16 {
        return Err(VerifyErrorKind::UnsupportedNameSyntax);
    }
    let name = match mapped_v4(name) {
        Some(v4) if excluded && address.len() == 4 => v4,
        _ => name,
    };
    if address.len() != name.len() {
        return Ok(false);
    }
    Ok(name
        .iter()
        .zip(address)
        .zip(mask)
        .all(|((n, a), m)| n & m == a & m))
}

/// A URI's host against a host (exact) or a domain (`.example.com`, hosts
/// below it).
fn uri_within(host: Option<&str>, base: &str) -> Result<bool, VerifyErrorKind> {
    let host = host.ok_or(VerifyErrorKind::UnsupportedNameSyntax)?;
    if let Some(below) = base.strip_prefix('.') {
        return Ok(host.len() > base.len() && host.ends_with(base) && !below.is_empty());
    }
    Ok(host == base)
}

/// The host of a URI, lowercase without a final dot, as a DNS name is
/// compared; `None` for a URI with no authority, or whose host is an IP
/// literal and so has no host name to compare.
fn uri_host(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once(':')?;
    if scheme.is_empty() {
        return None;
    }
    let authority = rest.strip_prefix("//")?;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port.split(':').next().unwrap_or(host_port);
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || crate::IpAddress::parse(host).is_some() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::{
        VerifyErrorKind, dns_base, dns_name, dns_within, email_base, email_within, ip_within,
        mailbox, uri_host, uri_within,
    };

    fn dns(name: &str, base: &str, excluded: bool) -> Result<bool, VerifyErrorKind> {
        dns_within(
            dns_name(name).as_deref(),
            dns_base(base).as_deref(),
            excluded,
        )
    }

    fn email(name: &str, base: &str) -> Result<bool, VerifyErrorKind> {
        email_within(mailbox(name).as_ref(), email_base(base).as_ref())
    }

    fn ip(name: &[u8], base: &[u8], excluded: bool) -> Result<bool, VerifyErrorKind> {
        let (address, mask) = base.split_at(base.len() / 2);
        ip_within(name, Some(&(address.to_vec(), mask.to_vec())), excluded)
    }

    #[test]
    fn dns_names_add_labels_on_the_left() {
        assert_eq!(dns("example.com", "example.com", false), Ok(true));
        assert_eq!(dns("a.Example.com", "example.com", false), Ok(true));
        assert_eq!(dns("a.example.com.", "Example.COM.", false), Ok(true));
        assert_eq!(dns("badexample.com", "example.com", false), Ok(false));
        assert_eq!(dns("example.com", ".example.com", false), Ok(false));
        assert_eq!(dns("a.example.com", ".example.com", false), Ok(true));
        assert_eq!(dns("*.example.com", "bad.example.com", true), Ok(true));
        assert_eq!(dns("*.example.com", "bad.example.com", false), Ok(false));
        assert_eq!(
            dns("a..example.com", "example.com", false),
            Err(VerifyErrorKind::UnsupportedNameSyntax)
        );
        assert_eq!(
            dns("a.example.com", "a..com", false),
            Err(VerifyErrorKind::UnsupportedConstraintSyntax)
        );
    }

    #[test]
    fn emails_match_mailbox_host_and_domain() {
        assert_eq!(email("a@example.com", "a@example.com"), Ok(true));
        assert_eq!(email("A@example.com", "a@example.com"), Ok(false));
        assert_eq!(email("a@EXAMPLE.com", "example.com"), Ok(true));
        assert_eq!(email("a@sub.example.com", "example.com"), Ok(false));
        assert_eq!(email("a@sub.example.com", ".example.com"), Ok(true));
        assert_eq!(email("a@example.com", ".example.com"), Ok(false));
        assert_eq!(
            email("invalid@address@example.com", "example.com"),
            Err(VerifyErrorKind::UnsupportedNameSyntax)
        );
        assert_eq!(email("\"a@b\"@example.com", "example.com"), Ok(true));
    }

    #[test]
    fn ip_addresses_match_under_the_mask() {
        let net = [192, 0, 2, 0, 255, 255, 255, 0];
        assert_eq!(ip(&[192, 0, 2, 7], &net, false), Ok(true));
        assert_eq!(ip(&[192, 0, 3, 7], &net, false), Ok(false));
        assert_eq!(ip(&[0; 16], &net, false), Ok(false));
        let mut mapped = [0u8; 16];
        mapped[10] = 0xff;
        mapped[11] = 0xff;
        mapped[12..].copy_from_slice(&[192, 0, 2, 7]);
        assert_eq!(ip(&mapped, &net, true), Ok(true));
        assert_eq!(ip(&mapped, &net, false), Ok(false));
    }

    #[test]
    fn uri_hosts_come_from_the_authority() {
        assert_eq!(
            uri_host("https://user@Host.Example:8443/x").as_deref(),
            Some("host.example")
        );
        assert_eq!(
            uri_host("https://evil.example.com./x").as_deref(),
            Some("evil.example.com")
        );
        assert_eq!(uri_host("urn:example:a"), None);
        assert_eq!(uri_host("https://[::1]/"), None);
        assert_eq!(uri_host("https://192.0.2.1/"), None);
        assert_eq!(uri_within(Some("a.example.com"), ".example.com"), Ok(true));
        assert_eq!(uri_within(Some("example.com"), ".example.com"), Ok(false));
        assert_eq!(
            uri_within(None, "example.com"),
            Err(VerifyErrorKind::UnsupportedNameSyntax)
        );
    }
}
