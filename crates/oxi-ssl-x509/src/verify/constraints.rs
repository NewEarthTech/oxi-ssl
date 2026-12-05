//! Name constraints (RFC 5280 sections 4.2.1.10 and 6.1.3 (b) and (c),
//! with RFC 9598 for SmtpUTF8Mailbox names).
//!
//! The constraints of every CA above a certificate are kept as they were
//! read, and each name is checked against each CA's: it must fall in one of
//! that CA's permitted subtrees of its form, when the CA has any of that
//! form, and in none of its excluded ones. That is the intersection and
//! union of section 6.1.4 (g) without computing them.

use alloc::string::String;
use alloc::vec::Vec;

use crate::verify::error::VerifyErrorKind;
use crate::verify::identity::{SMTP_UTF8_MAILBOX, to_a_labels, utf8_mailbox};
use crate::verify::names::canonical;
use crate::{AttributeValue, GeneralName, GeneralSubtree, Name, NameConstraints, SubjectAltName};

/// The most name-to-subtree comparisons one certificate may cost, so a
/// certificate with many names under constraints with many subtrees stays
/// bounded.
const MAX_COMPARISONS: usize = 1 << 20;

/// A name of a certificate, in the form a constraint compares it in.
enum Subject<'a> {
    Directory(&'a Name),
    Dns(&'a str),
    Email(String),
    Ip(&'a [u8]),
    Uri(&'a str),
    /// A name of a form oxi-ssl does not constrain, by GeneralName tag
    /// number (and type-id for otherName).
    Other(u8),
}

/// The form a subtree constrains.
fn form_of(base: &GeneralName) -> u8 {
    match base {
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

impl Subject<'_> {
    fn form(&self) -> u8 {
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

/// Every name a certificate is constrained on: its subject (when not
/// empty), each emailAddress attribute of it, and its subjectAltName
/// entries.
fn subjects<'a>(subject: &'a Name, san: Option<&'a SubjectAltName>) -> Vec<Subject<'a>> {
    let mut names = Vec::new();
    if !subject.is_empty() {
        names.push(Subject::Directory(subject));
    }
    for attribute in subject.attributes() {
        if *attribute.oid() == crate::name::attribute::EMAIL_ADDRESS
            && let AttributeValue::Ia5(text) = attribute.value()
        {
            names.push(Subject::Email(text.clone()));
        }
    }
    for name in san.map(|san| san.0.as_slice()).unwrap_or_default() {
        names.push(match name {
            GeneralName::DnsName(text) => Subject::Dns(text),
            GeneralName::Rfc822Name(text) => Subject::Email(text.clone()),
            GeneralName::IpAddress(octets) => Subject::Ip(octets),
            GeneralName::DirectoryName(name) => Subject::Directory(name),
            GeneralName::Uri(text) => Subject::Uri(text),
            GeneralName::OtherName { type_id, value } if *type_id == SMTP_UTF8_MAILBOX => {
                match utf8_mailbox(value) {
                    Some(text) => Subject::Email(text),
                    None => Subject::Other(0),
                }
            }
            other => Subject::Other(form_of(other)),
        });
    }
    names
}

/// Checks a certificate's names against the constraints of each CA above
/// it, and gives the first failure.
pub(crate) fn check(
    subject: &Name,
    san: Option<&SubjectAltName>,
    constraints: &[&NameConstraints],
) -> Result<(), VerifyErrorKind> {
    if constraints.is_empty() {
        return Ok(());
    }
    let names = subjects(subject, san);
    let subtrees: usize = constraints
        .iter()
        .map(|c| c.permitted.len() + c.excluded.len())
        .sum();
    if names.len().saturating_mul(subtrees) > MAX_COMPARISONS {
        return Err(VerifyErrorKind::UnsupportedNameSyntax);
    }
    for set in constraints {
        for subtree in set.permitted.iter().chain(&set.excluded) {
            if subtree.minimum != 0 || subtree.maximum.is_some() {
                return Err(VerifyErrorKind::SubtreeMinMax);
            }
        }
        for name in &names {
            let form = name.form();
            let mut permitted = set
                .permitted
                .iter()
                .filter(|subtree| form_of(&subtree.base) == form)
                .peekable();
            if permitted.peek().is_some() {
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
            for subtree in set
                .excluded
                .iter()
                .filter(|subtree| form_of(&subtree.base) == form)
            {
                if within(name, subtree, true)? {
                    return Err(VerifyErrorKind::ExcludedViolation);
                }
            }
        }
    }
    Ok(())
}

/// Whether `name` falls in `subtree`. For an excluded subtree a wildcard
/// DNS name counts as inside when any name it matches is.
fn within(
    name: &Subject<'_>,
    subtree: &GeneralSubtree,
    excluded: bool,
) -> Result<bool, VerifyErrorKind> {
    match (name, &subtree.base) {
        (Subject::Directory(name), GeneralName::DirectoryName(base)) => {
            Ok(directory_within(name, base))
        }
        (Subject::Dns(name), GeneralName::DnsName(base)) => dns_within(name, base, excluded),
        (Subject::Email(name), GeneralName::Rfc822Name(base)) => email_within(name, base),
        (Subject::Ip(name), GeneralName::IpAddress(base)) => ip_within(name, base),
        (Subject::Uri(name), GeneralName::Uri(base)) => uri_within(name, base),
        _ => Err(VerifyErrorKind::UnsupportedConstraintType),
    }
}

/// The base's RDNs begin the name's, compared RDN by RDN in canonical form.
fn directory_within(name: &Name, base: &Name) -> bool {
    base.rdns().len() <= name.rdns().len()
        && base.rdns().iter().zip(name.rdns()).all(|(b, n)| {
            canonical(&Name::new(alloc::vec![b.clone()]))
                == canonical(&Name::new(alloc::vec![n.clone()]))
        })
}

/// A DNS name is in `base` when it is `base` or ends in `.base` (section
/// 4.2.1.10: labels added on the left). A base with a leading dot admits
/// only names below it. ASCII case does not matter.
fn dns_within(name: &str, base: &str, excluded: bool) -> Result<bool, VerifyErrorKind> {
    let name = lower(name.strip_suffix('.').unwrap_or(name));
    let base = lower(base.strip_suffix('.').unwrap_or(base));
    if name.is_empty() || name.split('.').any(str::is_empty) {
        return Err(VerifyErrorKind::UnsupportedNameSyntax);
    }
    if base.is_empty() {
        return Ok(true);
    }
    if base
        .split('.')
        .skip(usize::from(base.starts_with('.')))
        .any(str::is_empty)
    {
        return Err(VerifyErrorKind::UnsupportedConstraintSyntax);
    }
    if suffix_within(&name, &base) {
        return Ok(true);
    }
    // `*.S` matches every `l.S`; it overlaps an excluded `l.S` itself.
    if excluded && let Some(rest) = name.strip_prefix("*.") {
        let base = base.strip_prefix('.').unwrap_or(&base);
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

/// An email address against a mailbox (`a@example.com`, exact, the local
/// part octet for octet), a host (`example.com`, every mailbox at it), or a
/// domain (`.example.com`, every mailbox at a host below it). Domains
/// compare in lowercase A-labels.
fn email_within(name: &str, base: &str) -> Result<bool, VerifyErrorKind> {
    let (local, domain) = name
        .rsplit_once('@')
        .filter(|(local, _)| mailbox_local_part(local))
        .ok_or(VerifyErrorKind::UnsupportedNameSyntax)?;
    let domain = to_a_labels(domain).ok_or(VerifyErrorKind::UnsupportedNameSyntax)?;
    if let Some((base_local, base_domain)) = base.rsplit_once('@') {
        let base_domain =
            to_a_labels(base_domain).ok_or(VerifyErrorKind::UnsupportedConstraintSyntax)?;
        return Ok(base_local == local && base_domain == domain);
    }
    if base.is_empty() {
        return Ok(true);
    }
    if let Some(below) = base.strip_prefix('.') {
        let below = to_a_labels(below).ok_or(VerifyErrorKind::UnsupportedConstraintSyntax)?;
        return Ok(domain.len() > below.len()
            && domain.ends_with(&below)
            && domain.as_bytes().get(domain.len() - below.len() - 1) == Some(&b'.'));
    }
    let host = to_a_labels(base).ok_or(VerifyErrorKind::UnsupportedConstraintSyntax)?;
    Ok(domain == host)
}

/// A local part RFC 5321 section 4.1.2 allows: not empty, and an `@` only
/// inside a quoted string.
fn mailbox_local_part(local: &str) -> bool {
    let quoted = local.len() >= 2 && local.starts_with('"') && local.ends_with('"');
    !local.is_empty() && (quoted || !local.contains('@'))
}

/// An address against an address and a mask of the same family.
fn ip_within(name: &[u8], base: &[u8]) -> Result<bool, VerifyErrorKind> {
    if base.len() != 8 && base.len() != 32 {
        return Err(VerifyErrorKind::UnsupportedConstraintSyntax);
    }
    if name.len() != 4 && name.len() != 16 {
        return Err(VerifyErrorKind::UnsupportedNameSyntax);
    }
    let (address, mask) = base.split_at(base.len() / 2);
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
/// below it), case-insensitively. A URI with no authority, or whose host
/// is an IP literal, has no host name to compare.
fn uri_within(name: &str, base: &str) -> Result<bool, VerifyErrorKind> {
    let host = uri_host(name).ok_or(VerifyErrorKind::UnsupportedNameSyntax)?;
    let base = lower(base);
    if let Some(below) = base.strip_prefix('.') {
        return Ok(host.len() > base.len() && host.ends_with(&base) && !below.is_empty());
    }
    Ok(host == base)
}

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
    if host.is_empty() || crate::IpAddress::parse(host).is_some() {
        return None;
    }
    Some(lower(host))
}

fn lower(text: &str) -> String {
    text.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{dns_within, email_within, ip_within, uri_host};

    #[test]
    fn dns_names_add_labels_on_the_left() {
        assert_eq!(dns_within("example.com", "example.com", false), Ok(true));
        assert_eq!(dns_within("a.Example.com", "example.com", false), Ok(true));
        assert_eq!(
            dns_within("badexample.com", "example.com", false),
            Ok(false)
        );
        assert_eq!(dns_within("example.com", ".example.com", false), Ok(false));
        assert_eq!(dns_within("a.example.com", ".example.com", false), Ok(true));
        assert_eq!(
            dns_within("*.example.com", "bad.example.com", true),
            Ok(true)
        );
        assert_eq!(
            dns_within("*.example.com", "bad.example.com", false),
            Ok(false)
        );
    }

    #[test]
    fn emails_match_mailbox_host_and_domain() {
        assert_eq!(email_within("a@example.com", "a@example.com"), Ok(true));
        assert_eq!(email_within("A@example.com", "a@example.com"), Ok(false));
        assert_eq!(email_within("a@EXAMPLE.com", "example.com"), Ok(true));
        assert_eq!(email_within("a@sub.example.com", "example.com"), Ok(false));
        assert_eq!(email_within("a@sub.example.com", ".example.com"), Ok(true));
        assert_eq!(email_within("a@example.com", ".example.com"), Ok(false));
        assert_eq!(
            email_within("invalid@address@example.com", "example.com"),
            Err(super::VerifyErrorKind::UnsupportedNameSyntax)
        );
        assert_eq!(email_within("\"a@b\"@example.com", "example.com"), Ok(true));
    }

    #[test]
    fn ip_addresses_match_under_the_mask() {
        assert_eq!(
            ip_within(&[192, 0, 2, 7], &[192, 0, 2, 0, 255, 255, 255, 0]),
            Ok(true)
        );
        assert_eq!(
            ip_within(&[192, 0, 3, 7], &[192, 0, 2, 0, 255, 255, 255, 0]),
            Ok(false)
        );
        assert_eq!(
            ip_within(&[0; 16], &[192, 0, 2, 0, 255, 255, 255, 0]),
            Ok(false)
        );
    }

    #[test]
    fn uri_hosts_come_from_the_authority() {
        assert_eq!(
            uri_host("https://user@Host.Example:8443/x").as_deref(),
            Some("host.example")
        );
        assert_eq!(uri_host("urn:example:a"), None);
        assert_eq!(uri_host("https://[::1]/"), None);
        assert_eq!(uri_host("https://192.0.2.1/"), None);
    }
}
