//! Path building: a depth-first search from the target toward the trust
//! store, over the issuers each certificate's name points to.
//!
//! The candidate issuers of a certificate are the certificates whose
//! subject matches its issuer name (RFC 5280 section 7.1), whose key
//! identifiers and serial number agree with its authority key identifier,
//! and whose key is of the algorithm its signature needs.
//! They are tried in this order:
//!
//! 1. trusted before untrusted, as OpenSSL's `-trusted_first`;
//! 2. those whose key verifies the certificate's signature first;
//! 3. those valid at the validation time first;
//! 4. the later notAfter first;
//! 5. the order given: the store's order, then the intermediates'.
//!
//! A certificate never appears twice in a path, so a loop in the pool ends
//! the branch. A path ends at a certificate from the store that is
//! apparently self-signed, or at any store certificate with `partial_chain`.
//! An untrusted apparently self-signed certificate ends the branch without
//! an anchor. The search stops after [`MAX_EXPANSIONS`] certificates have
//! been expanded or [`MAX_PATHS`] complete paths validated, and checks at
//! most [`MAX_SIGNATURE_CHECKS`] signatures to order candidates, so a
//! hostile pool of cross-signed certificates costs a bounded amount of
//! work. Validation reuses the signatures path building checked.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::Certificate;
use crate::verify::error::{VerifyError, VerifyErrorKind};
use crate::verify::{Facts, TrustStore, VerifyOptions, names};

/// The most certificates the search expands, each costing a scan of the
/// pool and the store.
pub(crate) const MAX_EXPANSIONS: usize = 1024;

/// The most signatures path building checks to order candidates.
pub(crate) const MAX_SIGNATURE_CHECKS: usize = 256;

/// The most complete paths handed to validation.
pub(crate) const MAX_PATHS: usize = 16;

/// A path that reached a trust anchor, as the search hands it to
/// validation.
pub(crate) struct CompletePath<'p, 'a> {
    /// Every certificate the search has met.
    pub(crate) nodes: &'p [Facts<'a>],
    /// The path's certificates as indices into `nodes`, the target first
    /// and the anchor last.
    pub(crate) path: &'p [usize],
    /// For each certificate but the anchor, whether path building already
    /// verified its signature with the next one's key.
    pub(crate) checked: &'p [bool],
}

/// The candidate issuers of one certificate of the current path, and the
/// next one to try.
struct Frame {
    candidates: Vec<usize>,
    next: usize,
}

/// Whether `issuer`'s key is one `child`'s signature algorithm verifies with:
/// a key that decodes, of the algorithm the registry row names, as
/// openssl-verification-options(1) requires of a candidate issuer. A
/// signature whose algorithm names no oxi-ssl key (RSA until oxi-ssl reads
/// RSA keys) or that is not in the registry keeps its candidates, and so
/// does an EC key on a curve oxi-ssl lacks, so the path fails on the
/// signature with the reason. The TBSCertificate's signature field decides,
/// so an outer signatureAlgorithm that differs fails on the signature too.
fn key_fits(child: &Facts<'_>, issuer: &Facts<'_>) -> bool {
    let Some(needed) = child
        .certificate
        .tbs_signature()
        .algorithm()
        .and_then(crate::Algorithm::key)
    else {
        return true;
    };
    match issuer.public_key() {
        Ok(key) => key.algorithm() == needed,
        Err(crate::Error::PublicKey(oxi_ssl_pkcs::Error::UnsupportedCurve)) => true,
        Err(_) => false,
    }
}

/// The search state: every certificate it has met, the target at index 0,
/// then the intermediates, then store certificates as they are looked up.
pub(crate) struct Builder<'a> {
    nodes: Vec<Facts<'a>>,
    pool_end: usize,
    store: &'a TrustStore,
    store_nodes: Vec<Option<usize>>,
    options: &'a VerifyOptions,
    signatures: BTreeMap<(usize, usize), bool>,
    signature_checks: usize,
    expansions: usize,
}

impl<'a> Builder<'a> {
    pub(crate) fn new(
        target: &'a Certificate,
        intermediates: &'a [Certificate],
        store: &'a TrustStore,
        options: &'a VerifyOptions,
    ) -> Self {
        let mut nodes = vec![Facts::new(
            target,
            store.contains(target),
            names::canonical(target.subject()),
        )];
        for certificate in intermediates {
            let seen = nodes
                .iter()
                .any(|node| node.certificate.to_der() == certificate.to_der());
            if !seen && !store.contains(certificate) {
                nodes.push(Facts::new(
                    certificate,
                    false,
                    names::canonical(certificate.subject()),
                ));
            }
        }
        Self {
            pool_end: nodes.len(),
            nodes,
            store,
            store_nodes: vec![None; store.len()],
            options,
            signatures: BTreeMap::new(),
            signature_checks: 0,
            expansions: 0,
        }
    }

    /// The facts of the store certificate at `index`, looked up once.
    fn store_node(&mut self, index: usize) -> Option<usize> {
        if let Some(node) = self.store_nodes.get(index).copied().flatten() {
            return Some(node);
        }
        let anchor = self.store.anchors().get(index)?;
        if anchor.certificate.to_der() == self.nodes.first()?.certificate.to_der() {
            if let Some(slot) = self.store_nodes.get_mut(index) {
                *slot = Some(0);
            }
            return Some(0);
        }
        self.nodes.push(Facts::new(
            &anchor.certificate,
            true,
            anchor.subject.clone(),
        ));
        let node = self.nodes.len() - 1;
        if let Some(slot) = self.store_nodes.get_mut(index) {
            *slot = Some(node);
        }
        Some(node)
    }

    /// Whether `issuer`'s key verifies `child`'s signature, checked once.
    fn signature_verifies(&mut self, child: usize, issuer: usize) -> bool {
        if let Some(&known) = self.signatures.get(&(child, issuer)) {
            return known;
        }
        if self.signature_checks >= MAX_SIGNATURE_CHECKS {
            return false;
        }
        self.signature_checks += 1;
        let verifies = match (self.nodes.get(child), self.nodes.get(issuer)) {
            (Some(child_facts), Some(issuer_facts)) => issuer_facts
                .public_key()
                .is_ok_and(|key| child_facts.certificate.verify_signature(key).is_ok()),
            _ => false,
        };
        self.signatures.insert((child, issuer), verifies);
        verifies
    }

    /// The candidate issuers of `child`, best first, none already in
    /// `path`.
    fn candidates(&mut self, child: usize, path: &[usize]) -> Vec<usize> {
        let Some(issuer_name) = self.nodes.get(child).map(|node| node.issuer.clone()) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        let matching: Vec<usize> = self
            .store
            .anchors()
            .iter()
            .enumerate()
            .filter(|(_, anchor)| anchor.subject == issuer_name)
            .map(|(index, _)| index)
            .collect();
        for index in matching {
            if let Some(node) = self.store_node(index) {
                found.push(node);
            }
        }
        found.extend((1..self.pool_end).filter(|&index| {
            self.nodes
                .get(index)
                .is_some_and(|node| node.subject == issuer_name)
        }));
        found.retain(|&candidate| {
            !path.contains(&candidate)
                && candidate != child
                && match (self.nodes.get(child), self.nodes.get(candidate)) {
                    (Some(child), Some(candidate)) => {
                        child.authority_key_id_names(candidate) && key_fits(child, candidate)
                    }
                    _ => false,
                }
        });
        let time = self.options.time;
        let mut ranked: Vec<(
            bool,
            bool,
            bool,
            core::cmp::Reverse<oxi_ssl_asn1::DateTime>,
            usize,
        )> = Vec::with_capacity(found.len());
        for candidate in found {
            let verifies = self.signature_verifies(child, candidate);
            let Some(facts) = self.nodes.get(candidate) else {
                continue;
            };
            ranked.push((
                !facts.trusted,
                !verifies,
                !facts.valid_at(time),
                core::cmp::Reverse(facts.certificate.validity().not_after.date_time()),
                candidate,
            ));
        }
        ranked.sort();
        ranked.into_iter().map(|rank| rank.4).collect()
    }

    /// Whether the path ends at `node`: a store certificate that is
    /// apparently self-signed, or any with `partial_chain`.
    fn is_anchor(&self, node: usize) -> bool {
        self.nodes.get(node).is_some_and(|facts| {
            facts.trusted && (self.options.partial_chain || facts.apparently_self_signed())
        })
    }

    /// Why the branch `path` stopped short of an anchor.
    fn dead_end(&self, path: &[usize], too_long: bool) -> VerifyError {
        let depth = path.len().saturating_sub(1);
        let top = path.last().and_then(|&node| self.nodes.get(node));
        let kind = match top {
            _ if too_long => VerifyErrorKind::CertChainTooLong,
            Some(top) if !top.trusted && top.apparently_self_signed() => {
                if depth == 0 {
                    VerifyErrorKind::DepthZeroSelfSignedCert
                } else {
                    VerifyErrorKind::SelfSignedCertInChain
                }
            }
            Some(top) if top.trusted && depth > 0 => VerifyErrorKind::UnableToGetIssuerCert,
            _ => VerifyErrorKind::UnableToGetIssuerCertLocally,
        };
        VerifyError::new(kind, depth)
    }

    /// Runs the search, handing each [`CompletePath`] to `visit` until
    /// `visit` returns `true` or the paths run out. Returns why the first branch to stop short of
    /// an anchor stopped, if one did.
    pub(crate) fn search(
        &mut self,
        visit: &mut dyn FnMut(CompletePath<'_, 'a>) -> bool,
    ) -> Option<VerifyError> {
        let mut paths = 0;
        let max_len = self.options.max_depth.saturating_add(2);
        let mut first_dead_end: Option<VerifyError> = None;
        let mut path: Vec<usize> = vec![0];
        let mut frames: Vec<Frame> = Vec::new();
        loop {
            let top = path.last().copied().unwrap_or(0);
            if self.is_anchor(top) {
                let checked: Vec<bool> = path
                    .windows(2)
                    .map(|pair| match pair {
                        [child, issuer] => self.signatures.get(&(*child, *issuer)) == Some(&true),
                        _ => false,
                    })
                    .collect();
                paths += 1;
                let complete = CompletePath {
                    nodes: &self.nodes,
                    path: &path,
                    checked: &checked,
                };
                if visit(complete) || paths >= MAX_PATHS {
                    return first_dead_end;
                }
            } else if self.expansions >= MAX_EXPANSIONS {
                return first_dead_end;
            } else {
                self.expansions += 1;
                let ends_here = self
                    .nodes
                    .get(top)
                    .is_some_and(|facts| !facts.trusted && facts.apparently_self_signed());
                let too_long = path.len() >= max_len;
                let candidates = if ends_here || too_long {
                    Vec::new()
                } else {
                    self.candidates(top, &path)
                };
                if candidates.is_empty() && first_dead_end.is_none() {
                    first_dead_end = Some(self.dead_end(&path, too_long && !ends_here));
                }
                frames.push(Frame {
                    candidates,
                    next: 0,
                });
            }
            loop {
                if frames.len() == path.len() {
                    if let Some(frame) = frames.last_mut()
                        && let Some(&next) = frame.candidates.get(frame.next)
                    {
                        frame.next += 1;
                        path.push(next);
                        break;
                    }
                    frames.pop();
                }
                path.pop();
                if path.is_empty() {
                    return first_dead_end;
                }
            }
        }
    }
}
