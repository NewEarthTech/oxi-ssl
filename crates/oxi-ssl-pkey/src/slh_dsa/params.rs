//! The twelve parameter sets of FIPS 205 Table 2 and the names OpenSSL gives
//! them.

/// The hash functions that instantiate H_msg, PRF, PRF_msg, F, H and T_l:
/// SHAKE256 (FIPS 205 section 11.1) or SHA-2 (section 11.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Family {
    Sha2,
    Shake,
}

/// The claimed security category, which fixes n at 16, 24 or 32 bytes
/// (FIPS 205 section 11). For SHA-2 it also picks section 11.2.1 (category
/// 1) or 11.2.2 (categories 3 and 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Category {
    One,
    Three,
    Five,
}

/// One row of FIPS 205 Table 2, with the names `openssl list` prints for it.
pub(super) struct Params {
    /// The name OpenSSL prints, such as `SLH-DSA-SHA2-128s`.
    pub(super) name: &'static str,
    /// The `id-slh-dsa-...` alias.
    pub(super) alias: &'static str,
    /// The object identifier in dotted form (RFC 9909).
    pub(super) oid: &'static str,
    pub(super) family: Family,
    pub(super) category: Category,
    /// Total height of the hypertree, h.
    pub(super) h: u32,
    /// Number of hypertree layers, d.
    pub(super) d: u32,
    /// Height of each XMSS tree, h′ = h / d.
    pub(super) hp: u32,
    /// Height of each FORS tree, a.
    pub(super) a: u32,
    /// Number of FORS trees, k.
    pub(super) k: u32,
    /// Bits per WOTS+ hash chain, lg_w.
    pub(super) lg_w: u32,
    /// Message digest length in bytes, m.
    pub(super) m: usize,
    /// Signature length in bytes.
    pub(super) sig_bytes: usize,
}

/// The largest n in bytes.
pub(super) const MAX_N: usize = 32;
/// The largest WOTS+ len, 2n + 3 for n = 32 (FIPS 205 section 5).
pub(super) const MAX_LEN: usize = 67;
/// The largest k.
pub(super) const MAX_K: usize = 35;
/// The largest m.
pub(super) const MAX_M: usize = 49;

impl Params {
    /// The security parameter n in bytes.
    pub(super) const fn n(&self) -> usize {
        match self.category {
            Category::One => 16,
            Category::Three => 24,
            Category::Five => 32,
        }
    }

    /// len1 = ⌈8n / lg_w⌉ (equation 5.2): the WOTS+ chains that sign the
    /// message.
    pub(super) const fn len1(&self) -> usize {
        (8 * self.n()).div_ceil(self.lg_w as usize)
    }

    /// len2 (equation 5.3, computed as Algorithm 1 does): the WOTS+ chains
    /// that sign the checksum.
    pub(super) const fn len2(&self) -> usize {
        let w = 1usize << self.lg_w;
        let max_checksum = self.len1() * (w - 1);
        let mut len2 = 1;
        let mut capacity = w;
        while capacity <= max_checksum {
            len2 += 1;
            capacity *= w;
        }
        len2
    }

    /// len = len1 + len2 (equation 5.4).
    pub(super) const fn len(&self) -> usize {
        self.len1() + self.len2()
    }

    /// The bytes of the message digest that FORS signs, ⌈k·a / 8⌉.
    pub(super) const fn md_bytes(&self) -> usize {
        (self.k as usize * self.a as usize).div_ceil(8)
    }

    /// The bytes of the digest that pick the XMSS tree, ⌈(h − h′) / 8⌉.
    pub(super) const fn tree_bytes(&self) -> usize {
        (self.h as usize - self.hp as usize).div_ceil(8)
    }

    /// The bytes of the digest that pick the WOTS+ leaf, ⌈h′ / 8⌉.
    pub(super) const fn leaf_bytes(&self) -> usize {
        (self.hp as usize).div_ceil(8)
    }

    /// The signature length in n-byte nodes: R, the FORS signature and the
    /// hypertree signature (FIPS 205 Figure 17).
    pub(super) const fn sig_nodes(&self) -> usize {
        1 + self.k as usize * (1 + self.a as usize) + self.h as usize + self.d as usize * self.len()
    }
}

macro_rules! sets {
    ($($variant:ident, $name:literal, $alias:literal, $arc:literal, $family:ident, $category:ident,
       $h:literal, $d:literal, $hp:literal, $a:literal, $k:literal, $lg_w:literal, $m:literal,
       $sig:literal;)*) => {
        /// An SLH-DSA parameter set (FIPS 205 Table 2).
        ///
        /// `s` sets have smaller signatures and `f` sets sign faster. n is 16,
        /// 24 or 32 bytes for the 128, 192 and 256 sets, which FIPS 205 claims
        /// for security categories 1, 3 and 5.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ParameterSet {
            $(#[doc = $name] $variant,)*
        }

        impl ParameterSet {
            /// Every parameter set, in the order of FIPS 205 Table 2 with
            /// SHA2 before SHAKE.
            pub const ALL: [ParameterSet; 12] = [$(Self::$variant),*];
        }

        /// Table 2, indexed by [`ParameterSet`].
        const TABLE: [Params; 12] = [$(Params {
            name: $name,
            alias: $alias,
            oid: concat!("2.16.840.1.101.3.4.3.", $arc),
            family: Family::$family,
            category: Category::$category,
            h: $h,
            d: $d,
            hp: $hp,
            a: $a,
            k: $k,
            lg_w: $lg_w,
            m: $m,
            sig_bytes: $sig,
        }),*];
    };
}

// Columns: n (by category), h, d, h′, a, k, lg_w, m and signature bytes from FIPS
// 205 Table 2; OID arcs from RFC 9909 and `openssl list`.
sets! {
    Sha2_128s, "SLH-DSA-SHA2-128s", "id-slh-dsa-sha2-128s", 20, Sha2, One, 63, 7, 9, 12, 14, 4, 30, 7856;
    Sha2_128f, "SLH-DSA-SHA2-128f", "id-slh-dsa-sha2-128f", 21, Sha2, One, 66, 22, 3, 6, 33, 4, 34, 17088;
    Sha2_192s, "SLH-DSA-SHA2-192s", "id-slh-dsa-sha2-192s", 22, Sha2, Three, 63, 7, 9, 14, 17, 4, 39, 16224;
    Sha2_192f, "SLH-DSA-SHA2-192f", "id-slh-dsa-sha2-192f", 23, Sha2, Three, 66, 22, 3, 8, 33, 4, 42, 35664;
    Sha2_256s, "SLH-DSA-SHA2-256s", "id-slh-dsa-sha2-256s", 24, Sha2, Five, 64, 8, 8, 14, 22, 4, 47, 29792;
    Sha2_256f, "SLH-DSA-SHA2-256f", "id-slh-dsa-sha2-256f", 25, Sha2, Five, 68, 17, 4, 9, 35, 4, 49, 49856;
    Shake128s, "SLH-DSA-SHAKE-128s", "id-slh-dsa-shake-128s", 26, Shake, One, 63, 7, 9, 12, 14, 4, 30, 7856;
    Shake128f, "SLH-DSA-SHAKE-128f", "id-slh-dsa-shake-128f", 27, Shake, One, 66, 22, 3, 6, 33, 4, 34, 17088;
    Shake192s, "SLH-DSA-SHAKE-192s", "id-slh-dsa-shake-192s", 28, Shake, Three, 63, 7, 9, 14, 17, 4, 39, 16224;
    Shake192f, "SLH-DSA-SHAKE-192f", "id-slh-dsa-shake-192f", 29, Shake, Three, 66, 22, 3, 8, 33, 4, 42, 35664;
    Shake256s, "SLH-DSA-SHAKE-256s", "id-slh-dsa-shake-256s", 30, Shake, Five, 64, 8, 8, 14, 22, 4, 47, 29792;
    Shake256f, "SLH-DSA-SHAKE-256f", "id-slh-dsa-shake-256f", 31, Shake, Five, 68, 17, 4, 9, 35, 4, 49, 49856;
}

impl ParameterSet {
    pub(super) const fn params(self) -> &'static Params {
        &TABLE[self as usize]
    }

    /// The name OpenSSL prints for it, such as `SLH-DSA-SHA2-128s`.
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// The parameter set `name` refers to, ignoring ASCII case: its
    /// [`name`](Self::name), its `id-slh-dsa-...` alias, or its object
    /// identifier in dotted form, the spellings `openssl genpkey -algorithm`
    /// accepts.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|set| {
            let params = set.params();
            [params.name, params.alias, params.oid]
                .iter()
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    /// The security parameter n in bytes: 16, 24 or 32.
    pub fn n(self) -> usize {
        self.params().n()
    }

    /// The public key length in bytes, 2n: PK.seed ‖ PK.root.
    pub fn public_key_len(self) -> usize {
        2 * self.n()
    }

    /// The private key length in bytes, 4n: SK.seed ‖ SK.prf ‖ PK.seed ‖
    /// PK.root.
    pub fn private_key_len(self) -> usize {
        4 * self.n()
    }

    /// The signature length in bytes.
    pub fn signature_len(self) -> usize {
        self.params().sig_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_K, MAX_LEN, MAX_M, MAX_N, ParameterSet};

    #[test]
    fn table_m_matches_the_digest_split_of_section_9() {
        for set in ParameterSet::ALL {
            let p = set.params();
            assert_eq!(
                p.m,
                p.md_bytes() + p.tree_bytes() + p.leaf_bytes(),
                "{set:?}"
            );
        }
    }

    #[test]
    fn table_signature_length_matches_figure_17() {
        for set in ParameterSet::ALL {
            let p = set.params();
            assert_eq!(p.sig_bytes, p.sig_nodes() * p.n(), "{set:?}");
        }
    }

    #[test]
    fn table_height_splits_evenly_into_layers() {
        for set in ParameterSet::ALL {
            let p = set.params();
            assert_eq!(p.hp * p.d, p.h, "{set:?}");
        }
    }

    #[test]
    fn wots_len_is_2n_plus_3_for_lg_w_4() {
        for set in ParameterSet::ALL {
            let p = set.params();
            assert_eq!((p.len1(), p.len2()), (2 * p.n(), 3), "{set:?}");
        }
    }

    #[test]
    fn buffer_bounds_cover_every_set() {
        for set in ParameterSet::ALL {
            let p = set.params();
            assert!(p.n() <= MAX_N, "{set:?}");
            assert!(p.len() <= MAX_LEN, "{set:?}");
            assert!(p.k as usize <= MAX_K, "{set:?}");
            assert!(p.m <= MAX_M, "{set:?}");
            assert!(p.tree_bytes() <= 8 && p.leaf_bytes() <= 4, "{set:?}");
        }
    }

    #[test]
    fn from_name_accepts_every_spelling_in_any_case() {
        for set in ParameterSet::ALL {
            let p = set.params();
            for name in [p.name, p.alias, p.oid] {
                assert_eq!(ParameterSet::from_name(name), Some(set), "{name}");
                assert_eq!(
                    ParameterSet::from_name(&name.to_ascii_lowercase()),
                    Some(set),
                    "{name}"
                );
                assert_eq!(
                    ParameterSet::from_name(&name.to_ascii_uppercase()),
                    Some(set),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn from_name_rejects_names_openssl_rejects() {
        for name in ["SLHDSA-SHA2-128f", "SLH-DSA-SHA2-128-24", "SLH-DSA", ""] {
            assert_eq!(ParameterSet::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn lengths_follow_figures_15_and_16() {
        let set = ParameterSet::Shake192f;
        assert_eq!(
            (
                set.n(),
                set.public_key_len(),
                set.private_key_len(),
                set.signature_len()
            ),
            (24, 48, 96, 35664)
        );
    }
}
