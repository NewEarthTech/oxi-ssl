//! The three ML-DSA parameter sets (FIPS 204 section 4, Tables 1 and 2).

use super::poly::Q;
use super::rounding::Gamma2;

/// An ML-DSA parameter set.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-DSA-44: security category 2, a 4 × 4 matrix.
    MlDsa44,
    /// ML-DSA-65: security category 3, a 6 × 5 matrix.
    MlDsa65,
    /// ML-DSA-87: security category 5, an 8 × 7 matrix.
    MlDsa87,
}

/// The values FIPS 204 Table 1 assigns to one parameter set, and the bit
/// widths of its encodings.
#[derive(Clone, Copy)]
pub(super) struct Spec {
    name: &'static str,
    /// Every other name `openssl` accepts for the set, compared ignoring
    /// ASCII case: the short name and the object identifier's name and
    /// number (RFC 9881).
    aliases: &'static [&'static str],
    pub(super) k: usize,
    pub(super) l: usize,
    /// η, the bound on the coefficients of s1 and s2.
    pub(super) eta: i32,
    /// bitlen(2η), the width of an s1 or s2 coefficient in a private key.
    pub(super) eta_bits: u32,
    /// τ, the number of ±1 coefficients of the challenge c.
    pub(super) tau: usize,
    /// λ/4, the length in bytes of the commitment hash c̃.
    pub(super) ctilde_len: usize,
    /// γ1, the bound on the coefficients of the mask y.
    pub(super) gamma1: i32,
    /// 1 + bitlen(γ1 − 1), the width of a z coefficient in a signature.
    pub(super) z_bits: u32,
    pub(super) gamma2: Gamma2,
    /// β = τ·η.
    pub(super) beta: i32,
    /// ω, the most hint bits a signature may set.
    pub(super) omega: usize,
}

/// The width of a t1 coefficient: bitlen(q − 1) − d.
pub(super) const T1_BITS: u32 = 10;
/// d, the number of low bits Power2Round drops from t.
pub(super) const D: u32 = 13;

impl Spec {
    /// pkEncode's output length: 32 + 32·k·(bitlen(q − 1) − d).
    pub(super) const fn public_key_len(self) -> usize {
        32 + 32 * self.k * T1_BITS as usize
    }

    /// skEncode's output length: 32 + 32 + 64 + 32·((k + ℓ)·bitlen(2η) + d·k).
    pub(super) const fn private_key_len(self) -> usize {
        128 + 32 * ((self.k + self.l) * self.eta_bits as usize + D as usize * self.k)
    }

    /// sigEncode's output length: λ/4 + 32·ℓ·(1 + bitlen(γ1 − 1)) + ω + k.
    pub(super) const fn signature_len(self) -> usize {
        self.ctilde_len + 32 * self.l * self.z_bits as usize + self.omega + self.k
    }
}

impl ParameterSet {
    /// Every parameter set, in declaration order.
    pub const ALL: &'static [ParameterSet] = &[Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// The length of the seed ξ that [`KeyGen_internal`] expands, in bytes.
    ///
    /// [`KeyGen_internal`]: super::SigningKey::from_seed
    pub const SEED_LEN: usize = 32;

    pub(super) const fn spec(self) -> Spec {
        match self {
            Self::MlDsa44 => Spec {
                name: "ML-DSA-44",
                aliases: &["MLDSA44", "id-ml-dsa-44", "2.16.840.1.101.3.4.3.17"],
                k: 4,
                l: 4,
                eta: 2,
                eta_bits: 3,
                tau: 39,
                ctilde_len: 32,
                gamma1: 1 << 17,
                z_bits: 18,
                gamma2: Gamma2::new((Q - 1) / 88),
                beta: 78,
                omega: 80,
            },
            Self::MlDsa65 => Spec {
                name: "ML-DSA-65",
                aliases: &["MLDSA65", "id-ml-dsa-65", "2.16.840.1.101.3.4.3.18"],
                k: 6,
                l: 5,
                eta: 4,
                eta_bits: 4,
                tau: 49,
                ctilde_len: 48,
                gamma1: 1 << 19,
                z_bits: 20,
                gamma2: Gamma2::new((Q - 1) / 32),
                beta: 196,
                omega: 55,
            },
            Self::MlDsa87 => Spec {
                name: "ML-DSA-87",
                aliases: &["MLDSA87", "id-ml-dsa-87", "2.16.840.1.101.3.4.3.19"],
                k: 8,
                l: 7,
                eta: 2,
                eta_bits: 3,
                tau: 60,
                ctilde_len: 64,
                gamma1: 1 << 19,
                z_bits: 20,
                gamma2: Gamma2::new((Q - 1) / 32),
                beta: 120,
                omega: 75,
            },
        }
    }

    /// The set whose matrix A is `k` × `l`. Each set has its own shape, so
    /// the shape names the set. Only [`Shape`] calls it, at compile time.
    const fn with_shape(k: usize, l: usize) -> Self {
        match (k, l) {
            (4, 4) => Self::MlDsa44,
            (6, 5) => Self::MlDsa65,
            (8, 7) => Self::MlDsa87,
            _ => panic!("FIPS 204 has no ML-DSA parameter set with this matrix shape"),
        }
    }

    /// The name `openssl` prints for the set, such as "ML-DSA-65".
    pub fn name(self) -> &'static str {
        self.spec().name
    }

    /// The set `name` refers to, ignoring ASCII case: its [`name`], the
    /// short name `openssl` also accepts ("MLDSA65"), or its object
    /// identifier as a name ("id-ml-dsa-65") or in dotted form
    /// ("2.16.840.1.101.3.4.3.18").
    ///
    /// [`name`]: ParameterSet::name
    ///
    /// # Examples
    ///
    /// ```
    /// use oxi_ssl_pkey::ml_dsa::ParameterSet;
    ///
    /// assert_eq!(ParameterSet::from_name("mldsa65"), Some(ParameterSet::MlDsa65));
    /// assert_eq!(ParameterSet::MlDsa65.name(), "ML-DSA-65");
    /// ```
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|set| {
            let spec = set.spec();
            core::iter::once(&spec.name)
                .chain(spec.aliases)
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    /// The length of an encoded public key, in bytes (FIPS 204 Table 2).
    pub fn public_key_len(self) -> usize {
        self.spec().public_key_len()
    }

    /// The length of an encoded (expanded) private key, in bytes (FIPS 204
    /// Table 2).
    pub fn private_key_len(self) -> usize {
        self.spec().private_key_len()
    }

    /// The length of a signature, in bytes (FIPS 204 Table 2).
    pub fn signature_len(self) -> usize {
        self.spec().signature_len()
    }
}

/// The parameters of the set whose matrix A is `K` × `L`, for code written
/// once over the matrix shape.
pub(super) struct Shape<const K: usize, const L: usize>;

impl<const K: usize, const L: usize> Shape<K, L> {
    pub(super) const SET: ParameterSet = ParameterSet::with_shape(K, L);
    pub(super) const SPEC: Spec = Self::SET.spec();
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{ParameterSet, Shape};

    #[test]
    fn lengths_match_fips_204_table_2() {
        let lengths: Vec<_> = ParameterSet::ALL
            .iter()
            .map(|set| {
                (
                    set.private_key_len(),
                    set.public_key_len(),
                    set.signature_len(),
                )
            })
            .collect();
        assert_eq!(
            lengths,
            [(2560, 1312, 2420), (4032, 1952, 3309), (4896, 2592, 4627)]
        );
    }

    #[test]
    fn beta_is_tau_times_eta() {
        for set in ParameterSet::ALL {
            let spec = set.spec();
            assert_eq!(spec.beta as usize, spec.tau * spec.eta as usize, "{set:?}");
        }
    }

    #[test]
    fn shape_names_its_set() {
        assert_eq!(
            [Shape::<4, 4>::SET, Shape::<6, 5>::SET, Shape::<8, 7>::SET],
            [
                ParameterSet::MlDsa44,
                ParameterSet::MlDsa65,
                ParameterSet::MlDsa87
            ]
        );
    }

    #[test]
    fn from_name_accepts_every_spelling_openssl_accepts_in_any_case() {
        for &set in ParameterSet::ALL {
            let spec = set.spec();
            for name in core::iter::once(&spec.name).chain(spec.aliases) {
                assert_eq!(ParameterSet::from_name(name), Some(set), "{name}");
                assert_eq!(
                    ParameterSet::from_name(&name.to_ascii_lowercase()),
                    Some(set),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn from_name_rejects_names_openssl_rejects() {
        for name in ["MLDSA-65", "ML_DSA_65", "ML-DSA", "ML-DSA-66", ""] {
            assert_eq!(ParameterSet::from_name(name), None, "{name}");
        }
    }
}
