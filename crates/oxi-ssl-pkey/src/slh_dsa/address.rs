//! Addresses, ADRS (FIPS 205 sections 4.2 and 4.3, and Figure 18 for the
//! compressed form the SHA-2 sets hash).

/// The type word of an address, which says how its last three words read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    /// WOTS_HASH: key pair, chain, hash address.
    WotsHash = 0,
    /// WOTS_PK: key pair, then zeros.
    WotsPk = 1,
    /// TREE: zero, tree height, tree index.
    Tree = 2,
    /// FORS_TREE: key pair, tree height, tree index.
    ForsTree = 3,
    /// FORS_ROOTS: key pair, then zeros.
    ForsRoots = 4,
    /// WOTS_PRF: key pair, chain, zero.
    WotsPrf = 5,
    /// FORS_PRF: key pair, zero, tree index.
    ForsPrf = 6,
}

/// An address: layer, tree, type, and three words whose meaning the type
/// sets. FIPS 205 encodes the tree address in 12 bytes, but no parameter set
/// needs more than 64 bits of it, so the top four bytes are always zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Address {
    layer: u32,
    tree: u64,
    kind: Kind,
    /// Key pair address, or padding for TREE.
    key_pair: u32,
    /// Chain address or tree height.
    chain: u32,
    /// Hash address or tree index.
    hash: u32,
}

impl Address {
    /// The address of tree `tree` in layer `layer`, with type WOTS_HASH and
    /// the last three words zero: what `toByte(0, 32)` followed by
    /// setLayerAddress and setTreeAddress gives.
    pub(super) const fn new(layer: u32, tree: u64) -> Self {
        Self {
            layer,
            tree,
            kind: Kind::WotsHash,
            key_pair: 0,
            chain: 0,
            hash: 0,
        }
    }

    /// A copy with type `kind` and the last three words zero
    /// (setTypeAndClear).
    pub(super) const fn with_kind(self, kind: Kind) -> Self {
        Self {
            kind,
            key_pair: 0,
            chain: 0,
            hash: 0,
            ..self
        }
    }

    /// A copy with type `kind` that keeps the key pair address:
    /// setTypeAndClear then setKeyPairAddress(getKeyPairAddress()), as
    /// Algorithms 6 to 8, 14 and 17 do.
    pub(super) const fn with_kind_and_key_pair(self, kind: Kind) -> Self {
        Self {
            key_pair: self.key_pair,
            ..self.with_kind(kind)
        }
    }

    pub(super) const fn set_layer(&mut self, layer: u32) {
        self.layer = layer;
    }

    pub(super) const fn set_tree(&mut self, tree: u64) {
        self.tree = tree;
    }

    pub(super) const fn set_key_pair(&mut self, key_pair: u32) {
        self.key_pair = key_pair;
    }

    pub(super) const fn set_chain(&mut self, chain: u32) {
        self.chain = chain;
    }

    pub(super) const fn set_tree_height(&mut self, height: u32) {
        self.chain = height;
    }

    pub(super) const fn set_hash(&mut self, hash: u32) {
        self.hash = hash;
    }

    pub(super) const fn set_tree_index(&mut self, index: u32) {
        self.hash = index;
    }

    /// The 32-byte ADRS the SHAKE sets hash (Figure 2).
    pub(super) fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let fields: [&[u8]; 7] = [
            &self.layer.to_be_bytes(),
            &[0; 4],
            &self.tree.to_be_bytes(),
            &u32::from(self.kind as u8).to_be_bytes(),
            &self.key_pair.to_be_bytes(),
            &self.chain.to_be_bytes(),
            &self.hash.to_be_bytes(),
        ];
        fill(&mut out, &fields);
        out
    }

    /// The 22-byte ADRS_c the SHA-2 sets hash (Figure 18): the low byte of
    /// the layer, the low eight bytes of the tree address, the low byte of
    /// the type, then the last three words.
    pub(super) fn to_compressed(self) -> [u8; 22] {
        let mut out = [0u8; 22];
        let layer = self.layer.to_be_bytes();
        let fields: [&[u8]; 6] = [
            &layer[3..],
            &self.tree.to_be_bytes(),
            &[self.kind as u8],
            &self.key_pair.to_be_bytes(),
            &self.chain.to_be_bytes(),
            &self.hash.to_be_bytes(),
        ];
        fill(&mut out, &fields);
        out
    }

    /// ADRS_c (Figure 18) as the big-endian words SHA-256 reads: its 22
    /// bytes, with the last two in the high half of the sixth word and
    /// zeros in the low half.
    pub(super) fn compressed_words(self) -> [u32; 6] {
        let tree_high = (self.tree >> 32) as u32;
        let tree_low = self.tree as u32;
        let kind = u32::from(self.kind as u8);
        [
            (self.layer << 24) | (tree_high >> 8),
            (tree_high << 24) | (tree_low >> 8),
            (tree_low << 24) | (kind << 16) | (self.key_pair >> 16),
            (self.key_pair << 16) | (self.chain >> 16),
            (self.chain << 16) | (self.hash >> 16),
            self.hash << 16,
        ]
    }
}

/// Writes `fields` back to back into `out`, whose length is their total.
fn fill(out: &mut [u8], fields: &[&[u8]]) {
    let mut rest = out;
    for field in fields {
        let (head, tail) = rest.split_at_mut(field.len());
        head.copy_from_slice(field);
        rest = tail;
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, Kind};

    fn sample() -> Address {
        let mut adrs = Address::new(0x0102_0304, 0x1112_1314_1516_1718).with_kind(Kind::ForsTree);
        adrs.set_key_pair(0x2122_2324);
        adrs.set_tree_height(0x3132_3334);
        adrs.set_tree_index(0x4142_4344);
        adrs
    }

    #[test]
    fn to_bytes_lays_out_figure_2() {
        let expected: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0,
            0, 0, 3, 0x21, 0x22, 0x23, 0x24, 0x31, 0x32, 0x33, 0x34, 0x41, 0x42, 0x43, 0x44,
        ];
        assert_eq!(sample().to_bytes(), expected);
    }

    #[test]
    fn to_compressed_keeps_the_bytes_figure_18_names() {
        let full = sample().to_bytes();
        let mut expected = [0u8; 22];
        expected[0] = full[3];
        expected[1..9].copy_from_slice(&full[8..16]);
        expected[9] = full[19];
        expected[10..].copy_from_slice(&full[20..32]);
        assert_eq!(sample().to_compressed(), expected);
    }

    #[test]
    fn compressed_words_read_the_compressed_bytes_big_endian() {
        let mut bytes = [0u8; 24];
        bytes[..22].copy_from_slice(&sample().to_compressed());
        let expected: [u32; 6] = core::array::from_fn(|i| {
            u32::from_be_bytes([
                bytes[4 * i],
                bytes[4 * i + 1],
                bytes[4 * i + 2],
                bytes[4 * i + 3],
            ])
        });
        assert_eq!(sample().compressed_words(), expected);
    }

    #[test]
    fn with_kind_clears_the_last_three_words() {
        let cleared = sample().with_kind(Kind::Tree).to_bytes();
        assert_eq!(
            cleared[16..],
            [0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn with_kind_and_key_pair_keeps_only_the_key_pair() {
        let kept = sample().with_kind_and_key_pair(Kind::ForsPrf).to_bytes();
        assert_eq!(
            kept[16..],
            [0, 0, 0, 6, 0x21, 0x22, 0x23, 0x24, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }
}
