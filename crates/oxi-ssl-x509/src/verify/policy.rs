//! The valid_policy_graph of RFC 9618, which replaces RFC 5280's policy
//! tree: one node per policy and depth, with every parent it has, so the
//! graph grows with the policies and mappings in the path and not with the
//! number of paths through them.
//!
//! Policy qualifiers are not kept (RFC 9618 section 4.2 lets an
//! implementation omit them), so the output is the
//! user_constrained_policy_set as object identifiers.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_asn1::ObjectIdentifier;

use crate::verify::report::ValidPolicy;
use crate::{CertificatePolicies, PolicyMappings, PolicyQualifier};

const ANY_POLICY: ObjectIdentifier = CertificatePolicies::ANY_POLICY;

/// One node: its valid_policy, its expected_policy_set, the indices of its
/// parents in the layer above, and the criticality and qualifiers of the
/// certificate that asserted it.
#[derive(Clone, Debug)]
struct Node {
    policy: ObjectIdentifier,
    expected: Vec<ObjectIdentifier>,
    parents: Vec<usize>,
    critical: bool,
    qualifiers: Vec<PolicyQualifier>,
}

impl Node {
    fn is_any(&self) -> bool {
        self.policy == ANY_POLICY
    }

    fn valid(&self) -> ValidPolicy {
        ValidPolicy {
            policy: self.policy.clone(),
            critical: self.critical,
            qualifiers: self.qualifiers.clone(),
        }
    }
}

/// The valid_policy_graph: layer `x` holds the nodes at depth `x`, layer 0
/// the single anyPolicy node of RFC 9618 section 5.2 (a).
#[derive(Clone, Debug)]
pub(crate) struct PolicyGraph {
    layers: Vec<Vec<Node>>,
}

impl PolicyGraph {
    /// The initial graph: anyPolicy, expecting anyPolicy, at depth 0.
    pub(crate) fn new() -> Self {
        Self {
            layers: vec![vec![Node {
                policy: ANY_POLICY,
                expected: vec![ANY_POLICY],
                parents: Vec::new(),
                critical: false,
                qualifiers: Vec::new(),
            }]],
        }
    }

    /// How many nodes the graph holds, for tests that bound its size.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.layers.iter().map(Vec::len).sum()
    }

    fn last(&self) -> &[Node] {
        self.layers.last().map_or(&[], Vec::as_slice)
    }

    /// RFC 9618 section 5.3, step (d): adds the layer for a certificate
    /// with certificate policies `policies`, in an extension that is
    /// `critical` or not. `any_allowed` is whether its anyPolicy counts:
    /// inhibit_anyPolicy above 0, or a self-issued certificate that is not
    /// the last. Returns `None` when the graph
    /// becomes NULL. Lookups go through maps keyed by identifier, so the
    /// work grows with the policies and expected policies, not their
    /// product.
    pub(crate) fn add_certificate(
        mut self,
        policies: &CertificatePolicies,
        any_allowed: bool,
        critical: bool,
    ) -> Option<Self> {
        let parent_layer = self.last();
        let any_parent = parent_layer.iter().position(Node::is_any);
        let expecting = expecting(parent_layer);
        let mut layer: Vec<Node> = Vec::new();
        let mut in_layer: BTreeSet<&[u8]> = BTreeSet::new();
        for information in &policies.0 {
            let policy = &information.policy;
            if *policy == ANY_POLICY || !in_layer.insert(policy.as_bytes()) {
                continue;
            }
            let parents = match (expecting.get(policy.as_bytes()), any_parent) {
                (Some(parents), _) => parents.clone(),
                (None, Some(index)) => vec![index],
                (None, None) => {
                    in_layer.remove(policy.as_bytes());
                    continue;
                }
            };
            layer.push(Node {
                policy: policy.clone(),
                expected: vec![policy.clone()],
                parents,
                critical,
                qualifiers: information.qualifiers.clone(),
            });
        }
        let any = policies.0.iter().find(|info| info.policy == ANY_POLICY);
        if let (Some(any), true) = (any, any_allowed) {
            for (bytes, parents) in &expecting {
                if in_layer.contains(bytes) {
                    continue;
                }
                let Some(policy) = parents.first().and_then(|&parent| {
                    parent_layer
                        .get(parent)?
                        .expected
                        .iter()
                        .find(|policy| policy.as_bytes() == *bytes)
                }) else {
                    continue;
                };
                layer.push(Node {
                    policy: policy.clone(),
                    expected: vec![policy.clone()],
                    parents: parents.clone(),
                    critical,
                    qualifiers: any.qualifiers.clone(),
                });
            }
        }
        self.layers.push(layer);
        self.prune()
    }

    /// RFC 9618 section 5.4: applies the policy mappings of the certificate
    /// whose layer is last. `mapping_allowed` is whether policy_mapping is
    /// above 0. Returns `None` when the graph becomes NULL.
    pub(crate) fn apply_mappings(
        mut self,
        mappings: &PolicyMappings,
        mapping_allowed: bool,
    ) -> Option<Self> {
        let mut mapped: BTreeMap<&[u8], (&ObjectIdentifier, Vec<ObjectIdentifier>)> =
            BTreeMap::new();
        for mapping in &mappings.0 {
            let entry = mapped
                .entry(mapping.issuer_domain_policy.as_bytes())
                .or_insert_with(|| (&mapping.issuer_domain_policy, Vec::new()));
            if !entry.1.contains(&mapping.subject_domain_policy) {
                entry.1.push(mapping.subject_domain_policy.clone());
            }
        }
        let depth = self.layers.len().checked_sub(1)?;
        let parent_any = depth
            .checked_sub(1)
            .and_then(|above| self.layers.get(above))
            .and_then(|above| above.iter().position(Node::is_any));
        let layer = self.layers.get_mut(depth)?;
        let positions: BTreeMap<Vec<u8>, usize> = layer
            .iter()
            .enumerate()
            .map(|(index, node)| (node.policy.as_bytes().to_vec(), index))
            .collect();
        let layer_any = layer
            .iter()
            .find(|node| node.is_any())
            .map(|node| (node.critical, node.qualifiers.clone()));
        let mut deleted = vec![false; layer.len()];
        for (bytes, (issuer_policy, subject_policies)) in mapped {
            match (positions.get(bytes), mapping_allowed) {
                (Some(&index), true) => {
                    if let Some(node) = layer.get_mut(index) {
                        node.expected = subject_policies;
                    }
                }
                (None, true) => {
                    if let (Some((critical, qualifiers)), Some(parent)) = (&layer_any, parent_any) {
                        layer.push(Node {
                            policy: issuer_policy.clone(),
                            expected: subject_policies,
                            parents: vec![parent],
                            critical: *critical,
                            qualifiers: qualifiers.clone(),
                        });
                    }
                }
                (Some(&index), false) => {
                    if let Some(flag) = deleted.get_mut(index) {
                        *flag = true;
                    }
                }
                (None, false) => {}
            }
        }
        let mut index = 0;
        layer.retain(|_| {
            let keep = !deleted.get(index).copied().unwrap_or(false);
            index += 1;
            keep
        });
        self.prune()
    }

    /// Deletes every node above the last layer that has no child, until
    /// none is left (RFC 9618 section 5.3 (d)(3) and 5.4 (b)(3)(ii)), and
    /// renumbers the parent indices. Returns `None` when the last layer is
    /// empty, the NULL graph.
    fn prune(mut self) -> Option<Self> {
        for depth in (1..self.layers.len()).rev() {
            let (above, below) = self.layers.split_at_mut(depth);
            let (Some(parents), Some(children)) = (above.last_mut(), below.first_mut()) else {
                continue;
            };
            let mut keep = vec![false; parents.len()];
            for child in children.iter() {
                for &parent in &child.parents {
                    if let Some(flag) = keep.get_mut(parent) {
                        *flag = true;
                    }
                }
            }
            let mut renumber = vec![usize::MAX; parents.len()];
            let mut next = 0;
            for (index, kept) in keep.iter().enumerate() {
                if *kept && let Some(slot) = renumber.get_mut(index) {
                    *slot = next;
                    next += 1;
                }
            }
            let mut index = 0;
            parents.retain(|_| {
                let kept = keep.get(index).copied().unwrap_or(false);
                index += 1;
                kept
            });
            for child in children.iter_mut() {
                for parent in &mut child.parents {
                    *parent = renumber.get(*parent).copied().unwrap_or(usize::MAX);
                }
                child.parents.retain(|&parent| parent != usize::MAX);
            }
        }
        if self.last().is_empty() {
            None
        } else {
            Some(self)
        }
    }

    /// RFC 9618 section 5.5, step (g): the user_constrained_policy_set for
    /// `initial`, the user-initial-policy-set (`[anyPolicy]` when empty).
    #[cfg(test)]
    pub(crate) fn user_constrained(&self, initial: &[ObjectIdentifier]) -> Vec<ObjectIdentifier> {
        self.constrained(initial)
            .1
            .into_iter()
            .map(|valid| valid.policy)
            .collect()
    }

    /// RFC 9618 section 5.5: the authority_constrained_policy_set, and the
    /// user_constrained_policy_set for `initial`, the user-initial-policy-set
    /// (`[anyPolicy]` when empty).
    pub(crate) fn constrained(
        &self,
        initial: &[ObjectIdentifier],
    ) -> (Vec<ValidPolicy>, Vec<ValidPolicy>) {
        let mut authority: Vec<ValidPolicy> = Vec::new();
        let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
        for (depth, layer) in self.layers.iter().enumerate() {
            let above = depth.checked_sub(1).and_then(|d| self.layers.get(d));
            for node in layer {
                let under_any = node.parents.len() == 1
                    && above
                        .and_then(|above| node.parents.first().and_then(|&p| above.get(p)))
                        .is_some_and(Node::is_any);
                let take = if node.is_any() {
                    depth + 1 == self.layers.len()
                } else {
                    under_any
                };
                if take && seen.insert(node.policy.as_bytes()) {
                    authority.push(node.valid());
                }
            }
        }
        let initial_is_any = initial.is_empty() || initial.contains(&ANY_POLICY);
        if initial_is_any {
            return (authority.clone(), authority);
        }
        let wanted: BTreeSet<&[u8]> = initial.iter().map(ObjectIdentifier::as_bytes).collect();
        let any_in_authority = seen.contains(ANY_POLICY.as_bytes());
        let mut user: Vec<ValidPolicy> = authority
            .iter()
            .filter(|valid| wanted.contains(valid.policy.as_bytes()))
            .cloned()
            .collect();
        let any_node = authority.iter().find(|valid| valid.policy == ANY_POLICY);
        if let (true, Some(any_node)) = (any_in_authority, any_node) {
            let present: BTreeSet<Vec<u8>> = user
                .iter()
                .map(|valid| valid.policy.as_bytes().to_vec())
                .collect();
            let mut added: BTreeSet<&[u8]> = BTreeSet::new();
            for policy in initial {
                if !present.contains(policy.as_bytes()) && added.insert(policy.as_bytes()) {
                    user.push(ValidPolicy {
                        policy: policy.clone(),
                        ..any_node.clone()
                    });
                }
            }
        }
        (authority, user)
    }
}

/// For each policy some node of `layer` expects, the indices of those
/// nodes, in order.
fn expecting(layer: &[Node]) -> BTreeMap<&[u8], Vec<usize>> {
    let mut map: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    for (index, node) in layer.iter().enumerate() {
        for policy in &node.expected {
            let parents = map.entry(policy.as_bytes()).or_default();
            if parents.last() != Some(&index) {
                parents.push(index);
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_asn1::ObjectIdentifier;

    use super::{ANY_POLICY, PolicyGraph};
    use crate::{CertificatePolicies, PolicyInformation, PolicyMapping, PolicyMappings};

    const GOLD: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.3.1");
    const SILVER: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.3.2");

    fn policies(list: &[ObjectIdentifier]) -> CertificatePolicies {
        CertificatePolicies(
            list.iter()
                .map(|policy| PolicyInformation {
                    policy: policy.clone(),
                    qualifiers: Vec::new(),
                })
                .collect(),
        )
    }

    #[test]
    fn a_policy_under_any_policy_is_the_valid_policy() {
        let graph = PolicyGraph::new()
            .add_certificate(&policies(&[GOLD]), true, false)
            .expect("gold");
        assert_eq!(graph.user_constrained(&[]), vec![GOLD]);
    }

    #[test]
    fn an_unmatched_policy_with_no_any_parent_makes_the_graph_null() {
        let graph = PolicyGraph::new()
            .add_certificate(&policies(&[GOLD]), true, false)
            .expect("gold");
        assert!(
            graph
                .add_certificate(&policies(&[SILVER]), true, false)
                .is_none()
        );
    }

    #[test]
    fn mapping_gold_to_silver_carries_gold_through() {
        let mappings = PolicyMappings(vec![PolicyMapping {
            issuer_domain_policy: GOLD,
            subject_domain_policy: SILVER,
        }]);
        let graph = PolicyGraph::new()
            .add_certificate(&policies(&[GOLD]), true, false)
            .and_then(|graph| graph.apply_mappings(&mappings, true))
            .and_then(|graph| graph.add_certificate(&policies(&[SILVER]), true, false))
            .expect("mapped");
        assert_eq!(graph.user_constrained(&[]), vec![GOLD]);
        assert_eq!(
            graph.user_constrained(&[SILVER]),
            Vec::<ObjectIdentifier>::new()
        );
    }

    #[test]
    fn inhibited_mapping_deletes_the_issuer_policy() {
        let mappings = PolicyMappings(vec![PolicyMapping {
            issuer_domain_policy: GOLD,
            subject_domain_policy: SILVER,
        }]);
        let graph = PolicyGraph::new()
            .add_certificate(&policies(&[GOLD, SILVER]), true, false)
            .and_then(|graph| graph.apply_mappings(&mappings, false))
            .expect("silver stays");
        assert_eq!(graph.user_constrained(&[]), vec![SILVER]);
    }

    #[test]
    fn any_policy_all_the_way_down_is_any_policy() {
        let graph = PolicyGraph::new()
            .add_certificate(&policies(&[ANY_POLICY]), true, false)
            .and_then(|graph| graph.add_certificate(&policies(&[ANY_POLICY]), true, false))
            .expect("any");
        assert_eq!(graph.user_constrained(&[]), vec![ANY_POLICY]);
        assert_eq!(graph.user_constrained(&[GOLD]), vec![GOLD]);
    }

    #[test]
    fn inhibited_any_policy_matches_nothing_new() {
        let graph = PolicyGraph::new().add_certificate(&policies(&[ANY_POLICY]), false, false);
        assert!(graph.is_none());
    }
}

#[cfg(test)]
mod bound {
    use alloc::vec::Vec;

    use oxi_ssl_asn1::ObjectIdentifier;

    use super::PolicyGraph;
    use crate::{CertificatePolicies, PolicyInformation, PolicyMapping, PolicyMappings};

    /// The policy `1.2.3.<index>`.
    fn policy(index: u64) -> ObjectIdentifier {
        let text = alloc::format!("1.2.3.{index}");
        text.parse()
            .unwrap_or(ObjectIdentifier::from_dotted("1.2.3"))
    }

    /// RFC 9618 section 3.2: every certificate asserts N policies and maps
    /// each to all N, so the RFC 5280 tree has N^depth leaves. The graph
    /// keeps N nodes per depth.
    #[test]
    fn the_exponential_chain_keeps_n_nodes_per_depth() {
        const N: u64 = 40;
        const DEPTH: usize = 16;
        let policies = CertificatePolicies(
            (0..N)
                .map(|index| PolicyInformation {
                    policy: policy(index),
                    qualifiers: Vec::new(),
                })
                .collect(),
        );
        let mappings = PolicyMappings(
            (0..N)
                .flat_map(|from| {
                    (0..N).map(move |to| PolicyMapping {
                        issuer_domain_policy: policy(from),
                        subject_domain_policy: policy(to),
                    })
                })
                .collect(),
        );
        let mut graph = Some(PolicyGraph::new());
        for _ in 0..DEPTH {
            graph = graph
                .and_then(|graph| graph.add_certificate(&policies, true, false))
                .and_then(|graph| graph.apply_mappings(&mappings, true));
        }
        let graph = graph.expect("policies stay valid");
        assert_eq!(graph.len(), 1 + DEPTH * usize::try_from(N).unwrap_or(0));
        assert_eq!(
            graph.user_constrained(&[]).len(),
            usize::try_from(N).unwrap_or(0)
        );
    }
}
