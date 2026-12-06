//! WOTS+, XMSS, the hypertree, FORS and the internal SLH-DSA functions
//! (FIPS 205 Algorithms 4 to 20), generic over the hash suite and n.
//!
//! Every value these algorithms pass around, from a WOTS+ chain value to a
//! tree root, is an n-byte node, so a node is a `[u8; N]` and a signature is
//! built as a list of nodes. Tree indices come from the message digest, and
//! the digest and every node a signature holds are public: secret data
//! reaches only hash inputs, never a branch or an index.
//!
//! SK.seed is borrowed from the key's heap allocation, never copied. Each
//! WOTS+ and FORS secret value is derived straight into the slot that ends
//! up holding its public image, a chain end, a signature node or a FORS
//! leaf, and F rewrites that slot in place, so no secret outlives the chain
//! that consumes it and none is returned, moved or passed by value.

use alloc::vec::Vec;

use subtle::ConstantTimeEq;

use super::address::{Address, Kind};
use super::params::{MAX_K, MAX_LEN, MAX_M, Params};
use super::suite::{Run, Suite};

/// An n-byte value.
type Node<const N: usize> = [u8; N];

/// The public half of a key: the parameters and the hash functions keyed by
/// PK.seed.
pub(super) struct Public<'p, S, const N: usize> {
    params: &'p Params,
    suite: S,
    pk_seed: Node<N>,
}

/// A whole key: the public half and SK.seed, borrowed from the key.
pub(super) struct Secret<'p, S, const N: usize> {
    public: Public<'p, S, N>,
    sk_seed: &'p Node<N>,
}

impl<'p, S: Suite<N>, const N: usize> Public<'p, S, N> {
    pub(super) fn new(params: &'p Params, pk_seed: &Node<N>) -> Self {
        Self {
            params,
            suite: S::new(pk_seed),
            pk_seed: *pk_seed,
        }
    }

    /// The base-w digits of an n-byte WOTS+ message followed by those of its
    /// checksum (Algorithm 7 lines 1 to 7), in the first len entries.
    fn wots_digits(&self, message: &Node<N>) -> [u32; MAX_LEN] {
        let p = self.params;
        let (len1, len2) = (p.len1(), p.len2());
        let mut digits = [0u32; MAX_LEN];
        let (message_digits, rest) = digits.split_at_mut(len1);
        base_2b(message, p.lg_w, message_digits);
        let w = 1u32 << p.lg_w;
        let checksum: u32 = message_digits.iter().map(|&digit| w - 1 - digit).sum();
        let len2_bits = len2 as u32 * p.lg_w;
        let checksum = checksum << ((8 - len2_bits % 8) % 8);
        let bytes = checksum.to_be_bytes();
        base_2b(
            &bytes[bytes.len() - len2_bits.div_ceil(8) as usize..],
            p.lg_w,
            &mut rest[..len2],
        );
        digits
    }

    /// Algorithm 8, wots_pkFromSig. `adrs` is the WOTS_HASH address of the
    /// key pair.
    fn wots_pk_from_sig(&self, sig: &[Node<N>], message: &Node<N>, adrs: Address) -> Node<N> {
        let len = self.params.len();
        let last = (1u32 << self.params.lg_w) - 1;
        let digits = self.wots_digits(message);
        let mut ends = [[0u8; N]; MAX_LEN];
        for (end, value) in ends.iter_mut().zip(sig) {
            *end = *value;
        }
        self.suite.runs(None, &mut ends[..len], |chain| {
            let digit = digits[chain];
            Run {
                prf: None,
                adrs: chain_address(adrs, chain),
                first: digit,
                steps: last - digit,
            }
        });
        let pk_adrs = adrs.with_kind_and_key_pair(Kind::WotsPk);
        self.suite.t(pk_adrs, &ends[..len])
    }

    /// The root of a subtree of height `height` whose leaves, at indices
    /// `first` on, are the first 2^height of `nodes`: H on each level in
    /// turn (lines 6 to 9 of Algorithm 9 and 9 to 12 of Algorithm 15), at
    /// `adrs` (a TREE or FORS_TREE address) with each parent's height and
    /// index, overwriting `nodes` from the front.
    fn reduce(&self, nodes: &mut [Node<N>], height: u32, first: u32, mut adrs: Address) -> Node<N> {
        for level in 1..=height {
            adrs.set_tree_height(level);
            for parent in 0..(1usize << (height - level)) {
                adrs.set_tree_index((first >> level) + parent as u32);
                let node = self
                    .suite
                    .h(adrs, &nodes[2 * parent], &nodes[2 * parent + 1]);
                nodes[parent] = node;
            }
        }
        nodes[0]
    }

    /// Lines 6 to 18 of Algorithm 11 and lines 4 to 18 of Algorithm 17: the
    /// root above `leaf`, the node at `index` on height 0, given its
    /// authentication path. `adrs` has the TREE or FORS_TREE type and key
    /// pair already set.
    fn climb(&self, mut adrs: Address, leaf: Node<N>, mut index: u32, auth: &[Node<N>]) -> Node<N> {
        let mut node = leaf;
        for (height, sibling) in (1u32..).zip(auth) {
            adrs.set_tree_height(height);
            let left = index.is_multiple_of(2);
            index /= 2;
            adrs.set_tree_index(index);
            node = if left {
                self.suite.h(adrs, &node, sibling)
            } else {
                self.suite.h(adrs, sibling, &node)
            };
        }
        node
    }

    /// Algorithm 11, xmss_pkFromSig. `sig` is the len WOTS+ nodes and the h′
    /// authentication nodes of one XMSS signature.
    fn xmss_pk_from_sig(
        &self,
        index: u32,
        sig: &[Node<N>],
        message: &Node<N>,
        adrs: Address,
    ) -> Node<N> {
        let (wots_sig, auth) = sig.split_at(self.params.len());
        let mut wots_adrs = adrs.with_kind(Kind::WotsHash);
        wots_adrs.set_key_pair(index);
        let leaf = self.wots_pk_from_sig(wots_sig, message, wots_adrs);
        self.climb(adrs.with_kind(Kind::Tree), leaf, index, auth)
    }

    /// Algorithm 13, ht_verify. `sig` is d XMSS signatures.
    fn ht_verify(
        &self,
        message: &Node<N>,
        sig: &[Node<N>],
        tree: u64,
        leaf: u32,
        pk_root: &Node<N>,
    ) -> bool {
        let p = self.params;
        let mut adrs = Address::new(0, tree);
        let (mut tree, mut leaf) = (tree, leaf);
        let mut node = *message;
        for (layer, xmss_sig) in (0u32..).zip(sig.chunks_exact(p.len() + p.hp as usize)) {
            if layer > 0 {
                leaf = low_bits(tree, p.hp) as u32;
                tree >>= p.hp;
                adrs.set_layer(layer);
                adrs.set_tree(tree);
            }
            node = self.xmss_pk_from_sig(leaf, xmss_sig, &node, adrs);
        }
        node.ct_eq(pk_root).into()
    }

    /// Algorithm 17, fors_pkFromSig. `sig` is k groups of a secret value
    /// and a FORS authentication path. `adrs` is the FORS_TREE address of
    /// the key pair.
    fn fors_pk_from_sig(&self, sig: &[Node<N>], md: &[u8], adrs: Address) -> Node<N> {
        let p = self.params;
        let k = p.k as usize;
        let mut indices = [0u32; MAX_K];
        base_2b(md, p.a, &mut indices[..k]);
        let mut roots = [[0u8; N]; MAX_K];
        let groups = sig.chunks_exact(p.a as usize + 1);
        for (tree, ((root, group), &index)) in
            (0u32..).zip(roots.iter_mut().zip(groups).zip(&indices[..k]))
        {
            let Some((sk, auth)) = group.split_first() else {
                continue;
            };
            let index = (tree << p.a) + index;
            let mut leaf_adrs = adrs;
            leaf_adrs.set_tree_height(0);
            leaf_adrs.set_tree_index(index);
            let mut leaf = *sk;
            self.suite.f(leaf_adrs, &mut leaf);
            *root = self.climb(adrs, leaf, index, auth);
        }
        self.suite
            .t(adrs.with_kind_and_key_pair(Kind::ForsRoots), &roots[..k])
    }

    /// The FORS message digest md and the tree and leaf indices that lines 6
    /// to 10 of Algorithm 19 (lines 9 to 13 of Algorithm 20) take from the
    /// m-byte `digest`.
    fn split_digest<'d>(&self, digest: &'d [u8]) -> (&'d [u8], u64, u32) {
        let p = self.params;
        let (md, rest) = digest.split_at(p.md_bytes());
        let (tree_bytes, rest) = rest.split_at(p.tree_bytes());
        let leaf_bytes = &rest[..p.leaf_bytes()];
        let tree = low_bits(to_int(tree_bytes), p.h - p.hp);
        let leaf = low_bits(to_int(leaf_bytes), p.hp) as u32;
        (md, tree, leaf)
    }

    /// Algorithm 20, slh_verify_internal, with M the concatenation of
    /// `message` and PK.root given apart from PK.seed.
    pub(super) fn verify(&self, pk_root: &Node<N>, message: &[&[u8]], signature: &[u8]) -> bool {
        let p = self.params;
        let (nodes, []) = signature.as_chunks::<N>() else {
            return false;
        };
        if nodes.len() != p.sig_nodes() {
            return false;
        }
        let Some((r, rest)) = nodes.split_first() else {
            return false;
        };
        let (fors_sig, ht_sig) = rest.split_at(p.k as usize * (p.a as usize + 1));
        let mut digest = [0u8; MAX_M];
        let digest = &mut digest[..p.m];
        S::h_msg(r, &self.pk_seed, pk_root, message, digest);
        let (md, tree, leaf) = self.split_digest(digest);
        let mut adrs = Address::new(0, tree).with_kind(Kind::ForsTree);
        adrs.set_key_pair(leaf);
        let pk_fors = self.fors_pk_from_sig(fors_sig, md, adrs);
        self.ht_verify(&pk_fors, ht_sig, tree, leaf, pk_root)
    }
}

impl<'p, S: Suite<N>, const N: usize> Secret<'p, S, N> {
    pub(super) fn new(params: &'p Params, sk_seed: &'p Node<N>, pk_seed: &Node<N>) -> Self {
        Self {
            public: Public::new(params, pk_seed),
            sk_seed,
        }
    }

    /// Algorithm 7, wots_sign, appending len nodes to `sig`: chain i of
    /// the key pair at `adrs` (a WOTS_HASH address) from its secret, PRF of
    /// its WOTS_PRF address, to the position of digit i.
    fn wots_sign(&self, message: &Node<N>, adrs: Address, sig: &mut Vec<Node<N>>) {
        let len = self.public.params.len();
        let digits = self.public.wots_digits(message);
        let start = sig.len();
        sig.resize(start + len, [0; N]);
        let sk_adrs = adrs.with_kind_and_key_pair(Kind::WotsPrf);
        self.public
            .suite
            .runs(Some(self.sk_seed), &mut sig[start..], move |chain| Run {
                prf: Some(chain_address(sk_adrs, chain)),
                adrs: chain_address(adrs, chain),
                first: 0,
                steps: digits[chain],
            });
    }

    /// Algorithm 9, xmss_node: the node at `index` on height `height` of the
    /// XMSS tree `adrs` names. A subtree of height at most
    /// [`LEAF_GROUP_HEIGHT`] computes its leaves together.
    fn xmss_node(&self, index: u32, height: u32, adrs: Address) -> Node<N> {
        if height <= LEAF_GROUP_HEIGHT {
            return self.xmss_subtree(index, height, adrs);
        }
        let left = self.xmss_node(2 * index, height - 1, adrs);
        let right = self.xmss_node(2 * index + 1, height - 1, adrs);
        let mut node_adrs = adrs.with_kind(Kind::Tree);
        node_adrs.set_tree_height(height);
        node_adrs.set_tree_index(index);
        self.public.suite.h(node_adrs, &left, &right)
    }

    /// Algorithm 9 for a subtree of height at most [`LEAF_GROUP_HEIGHT`]:
    /// its leaves, the WOTS+ public keys of Algorithm 6, together (every
    /// chain of every leaf in one call to [`Suite::runs`], then their T_len
    /// in one call to [`Suite::ts`]), then its inner nodes level by level.
    fn xmss_subtree(&self, index: u32, height: u32, adrs: Address) -> Node<N> {
        let p = self.public.params;
        let len = p.len();
        let last = (1u32 << p.lg_w) - 1;
        let width = 1usize << height;
        let first = index << height;
        let key_pair = move |chains: usize| first + (chains / len) as u32;
        let mut ends = [[0u8; N]; LEAF_GROUP * MAX_LEN];
        let ends = &mut ends[..width * len];
        let wots_adrs = adrs.with_kind(Kind::WotsHash);
        let sk_adrs = adrs.with_kind(Kind::WotsPrf);
        self.public.suite.runs(Some(self.sk_seed), ends, move |at| {
            let (mut prf, mut chain) = (sk_adrs, wots_adrs);
            prf.set_key_pair(key_pair(at));
            chain.set_key_pair(key_pair(at));
            Run {
                prf: Some(chain_address(prf, at % len)),
                adrs: chain_address(chain, at % len),
                first: 0,
                steps: last,
            }
        });
        let mut nodes = [[0u8; N]; LEAF_GROUP];
        let pk_adrs = adrs.with_kind(Kind::WotsPk);
        self.public.suite.ts(
            |leaf| {
                let mut leaf_adrs = pk_adrs;
                leaf_adrs.set_key_pair(first + leaf as u32);
                leaf_adrs
            },
            ends,
            &mut nodes[..width],
        );
        self.public
            .reduce(&mut nodes, height, first, adrs.with_kind(Kind::Tree))
    }

    /// Algorithm 10, xmss_sign, appending the WOTS+ signature and the
    /// authentication path to `sig`.
    fn xmss_sign(&self, message: &Node<N>, index: u32, adrs: Address, sig: &mut Vec<Node<N>>) {
        let mut wots_adrs = adrs.with_kind(Kind::WotsHash);
        wots_adrs.set_key_pair(index);
        self.wots_sign(message, wots_adrs, sig);
        for height in 0..self.public.params.hp {
            sig.push(self.xmss_node((index >> height) ^ 1, height, adrs));
        }
    }

    /// Algorithm 12, ht_sign, appending d XMSS signatures to `sig`.
    fn ht_sign(&self, message: &Node<N>, tree: u64, leaf: u32, sig: &mut Vec<Node<N>>) {
        let p = self.public.params;
        let mut adrs = Address::new(0, tree);
        let (mut tree, mut leaf) = (tree, leaf);
        let mut root = *message;
        for layer in 0..p.d {
            if layer > 0 {
                leaf = low_bits(tree, p.hp) as u32;
                tree >>= p.hp;
                adrs.set_layer(layer);
                adrs.set_tree(tree);
            }
            let start = sig.len();
            self.xmss_sign(&root, leaf, adrs, sig);
            if layer + 1 < p.d {
                root = self
                    .public
                    .xmss_pk_from_sig(leaf, &sig[start..], &root, adrs);
            }
        }
    }

    /// Algorithm 15, fors_node. A subtree of height at most
    /// [`LEAF_GROUP_HEIGHT`] computes its leaves together.
    fn fors_node(&self, index: u32, height: u32, adrs: Address) -> Node<N> {
        if height <= LEAF_GROUP_HEIGHT {
            return self.fors_subtree(index, height, adrs);
        }
        let left = self.fors_node(2 * index, height - 1, adrs);
        let right = self.fors_node(2 * index + 1, height - 1, adrs);
        let mut node_adrs = adrs;
        node_adrs.set_tree_height(height);
        node_adrs.set_tree_index(index);
        self.public.suite.h(node_adrs, &left, &right)
    }

    /// Algorithm 15 for a subtree of height at most [`LEAF_GROUP_HEIGHT`]:
    /// its leaves, F of their secrets (Algorithm 14), in one call to
    /// [`Suite::runs`], then its inner nodes level by level.
    fn fors_subtree(&self, index: u32, height: u32, adrs: Address) -> Node<N> {
        let mut nodes = [[0u8; N]; LEAF_GROUP];
        let width = 1usize << height;
        let first = index << height;
        let sk_adrs = adrs.with_kind_and_key_pair(Kind::ForsPrf);
        self.public
            .suite
            .runs(Some(self.sk_seed), &mut nodes[..width], move |leaf| {
                let leaf = first + leaf as u32;
                let mut prf = sk_adrs;
                prf.set_tree_index(leaf);
                let mut leaf_adrs = adrs;
                leaf_adrs.set_tree_height(0);
                Run {
                    prf: Some(prf),
                    adrs: leaf_adrs,
                    first: leaf,
                    steps: 1,
                }
            });
        self.public.reduce(&mut nodes, height, first, adrs)
    }

    /// Algorithm 16, fors_sign, appending k groups of a secret value and an
    /// authentication path to `sig`.
    fn fors_sign(&self, md: &[u8], adrs: Address, sig: &mut Vec<Node<N>>) {
        let p = self.public.params;
        let k = p.k as usize;
        let mut indices = [0u32; MAX_K];
        base_2b(md, p.a, &mut indices[..k]);
        for (tree, &index) in (0u32..).zip(&indices[..k]) {
            fors_sk_gen(
                &self.public.suite,
                self.sk_seed,
                adrs,
                (tree << p.a) + index,
                next_node(sig),
            );
            for height in 0..p.a {
                let sibling = (index >> height) ^ 1;
                sig.push(self.fors_node((tree << (p.a - height)) + sibling, height, adrs));
            }
        }
    }

    /// Algorithm 18 lines 1 to 3: PK.root, the root of the top XMSS tree.
    pub(super) fn root(&self) -> Node<N> {
        let p = self.public.params;
        self.xmss_node(0, p.hp, Address::new(p.d - 1, 0))
    }

    /// Algorithm 19, slh_sign_internal, with M the concatenation of
    /// `message` and opt_rand given (addrnd, or PK.seed for the
    /// deterministic variant).
    pub(super) fn sign(
        &self,
        sk_prf: &Node<N>,
        pk_root: &Node<N>,
        message: &[&[u8]],
        opt_rand: &Node<N>,
    ) -> Vec<u8> {
        let public = &self.public;
        let p = public.params;
        let r = S::prf_msg(sk_prf, opt_rand, message);
        let mut digest = [0u8; MAX_M];
        let digest = &mut digest[..p.m];
        S::h_msg(&r, &public.pk_seed, pk_root, message, digest);
        let (md, tree, leaf) = public.split_digest(digest);
        let mut adrs = Address::new(0, tree).with_kind(Kind::ForsTree);
        adrs.set_key_pair(leaf);
        let mut sig = Vec::with_capacity(p.sig_nodes());
        sig.push(r);
        self.fors_sign(md, adrs, &mut sig);
        let pk_fors = public.fors_pk_from_sig(&sig[1..], md, adrs);
        self.ht_sign(&pk_fors, tree, leaf, &mut sig);
        sig.into_flattened()
    }
}

/// Algorithm 14, fors_skGen, written into `out`: PRF of `sk_seed` at the
/// FORS_PRF address of the key pair of `adrs`, a FORS_TREE address, and leaf
/// `index`. Out of line, with SK.seed a parameter and the rest public
/// values, so that the constant-time scan (`scripts/ct-scans/slh-dsa.scan`)
/// starts at it with SK.seed alone secret.
#[inline(never)]
fn fors_sk_gen<S: Suite<N>, const N: usize>(
    suite: &S,
    sk_seed: &Node<N>,
    adrs: Address,
    index: u32,
    out: &mut Node<N>,
) {
    let mut sk_adrs = adrs.with_kind_and_key_pair(Kind::ForsPrf);
    sk_adrs.set_tree_index(index);
    suite.prf(sk_adrs, sk_seed, out);
}

/// The height of the XMSS and FORS subtrees whose leaves
/// [`Secret::xmss_subtree`] and [`Secret::fors_subtree`] compute together:
/// four leaves, which fill the four SHA-256 lanes of [`Suite::runs`] and
/// [`Suite::ts`] evenly.
const LEAF_GROUP_HEIGHT: u32 = 2;

/// The leaves of such a subtree.
const LEAF_GROUP: usize = 1 << LEAF_GROUP_HEIGHT;

/// `adrs` with chain address `chain`, a WOTS+ chain index below len.
fn chain_address(mut adrs: Address, chain: usize) -> Address {
    adrs.set_chain(chain as u32);
    adrs
}

/// A zero node appended to `sig`, for a value to be computed in place.
fn next_node<const N: usize>(sig: &mut Vec<Node<N>>) -> &mut Node<N> {
    let at = sig.len();
    sig.push([0; N]);
    &mut sig[at]
}

/// Algorithm 4, base_2b: the first `out.len()` base-2^b digits of `x`, most
/// significant bit first. `x` holds at least ⌈out.len()·b / 8⌉ bytes.
fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut bytes = x.iter();
    let mut bits = 0;
    let mut total = 0u32;
    for digit in out {
        while bits < b {
            total = (total << 8) | u32::from(bytes.next().copied().unwrap_or(0));
            bits += 8;
        }
        bits -= b;
        *digit = (total >> bits) & ((1 << b) - 1);
    }
}

/// Algorithm 2, toInt, for at most eight bytes.
fn to_int(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |total, &byte| (total << 8) | u64::from(byte))
}

/// `x mod 2^bits`, for 1 ≤ bits ≤ 64.
fn low_bits(x: u64, bits: u32) -> u64 {
    x & (u64::MAX >> (64 - bits))
}

#[cfg(test)]
mod tests {
    use super::{base_2b, low_bits, to_int};

    #[test]
    fn base_2b_splits_nibbles_most_significant_first() {
        let mut out = [0u32; 4];
        base_2b(&[0xab, 0xcd], 4, &mut out);
        assert_eq!(out, [0xa, 0xb, 0xc, 0xd]);
    }

    #[test]
    fn base_2b_reads_digits_across_byte_boundaries() {
        // 0b1010_1100 0b0011_0101 0b1111_0000 read as 6-bit digits.
        let mut out = [0u32; 3];
        base_2b(&[0xac, 0x35, 0xf0], 6, &mut out);
        assert_eq!(out, [0b101011, 0b000011, 0b010111]);
    }

    #[test]
    fn base_2b_takes_14_bit_digits() {
        let mut out = [0u32; 2];
        base_2b(&[0xff, 0xfc, 0x00, 0x0f], 14, &mut out);
        assert_eq!(out, [0x3fff, 0x0000]);
    }

    #[test]
    fn to_int_reads_big_endian() {
        assert_eq!(to_int(&[0x01, 0x02, 0x03]), 0x010203);
    }

    #[test]
    fn low_bits_keeps_all_64_bits_when_asked() {
        assert_eq!(low_bits(u64::MAX, 64), u64::MAX);
    }

    #[test]
    fn low_bits_masks_to_the_width() {
        assert_eq!(low_bits(0xffff, 9), 0x1ff);
    }
}
