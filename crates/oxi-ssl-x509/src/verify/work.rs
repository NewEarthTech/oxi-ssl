//! The work one [`verify`](super::verify) call may do.
//!
//! Signature checks, public-key decodes, issuer lookups and name-constraint
//! comparisons all draw on one budget, counted in estimated nanoseconds, so
//! no chain or pool makes a verification run long. The estimates are each
//! operation's cost measured in a release build on the machine
//! docs/research/x509-oracle.md names, rounded up; they need only be right
//! to within a small factor. When the budget runs out the verification
//! stops with [`VerifyErrorKind::WorkLimitExceeded`](super::VerifyErrorKind::WorkLimitExceeded).

use oxi_ssl_asn1::{Integer, Reader};
use oxi_ssl_pkcs::{KeyAlgorithm, SubjectPublicKeyInfo};

/// The budget of one verification: about a quarter of a second.
pub(crate) const WORK_LIMIT: u64 = 1 << 28;

/// The part of the budget path building may spend checking signatures only
/// to rank candidate issuers. Past it candidates are ranked without them.
const RANKING_LIMIT: u64 = 1 << 25;

/// The dearest signature check path building makes to rank candidates; a
/// dearer one, such as an RSA key with a huge public exponent, waits for
/// validation, which checks from the trust anchor down.
const RANKING_CHECK_LIMIT: u64 = 5_000_000;

/// One name comparison, or one candidate issuer looked at: 12 to 23 ns
/// measured over a million DNS and directory-name comparisons.
pub(crate) const COMPARISON: u64 = 20;

/// The work left.
#[derive(Debug)]
pub(crate) struct Budget {
    left: u64,
    ranking_left: u64,
    exhausted: bool,
}

/// The budget ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

impl Budget {
    pub(crate) fn new() -> Self {
        Self::with_limit(WORK_LIMIT)
    }

    pub(crate) fn with_limit(limit: u64) -> Self {
        Self {
            left: limit,
            ranking_left: RANKING_LIMIT,
            exhausted: false,
        }
    }

    /// Spends `cost`, or marks the budget exhausted when it is not there.
    pub(crate) fn spend(&mut self, cost: u64) -> Result<(), Exhausted> {
        match self.left.checked_sub(cost) {
            Some(left) if !self.exhausted => {
                self.left = left;
                Ok(())
            }
            _ => {
                self.exhausted = true;
                Err(Exhausted)
            }
        }
    }

    /// Spends `cost` on work that only ranks candidates, when the ranking
    /// share and the budget both hold it; otherwise spends nothing.
    pub(crate) fn spend_on_ranking(&mut self, cost: u64) -> bool {
        if self.exhausted
            || cost > RANKING_CHECK_LIMIT
            || cost > self.ranking_left
            || cost > self.left
        {
            return false;
        }
        self.ranking_left -= cost;
        self.left -= cost;
        true
    }

    /// Whether the ranking share has room for the cheapest check left.
    pub(crate) fn ranking_open(&self) -> bool {
        !self.exhausted && self.ranking_left >= 1_000
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted
    }

    /// The work left.
    pub(crate) fn left(&self) -> u64 {
        self.left
    }
}

/// The estimated cost of decoding a SubjectPublicKeyInfo into a key.
pub(crate) fn decode_cost(spki: &[u8]) -> u64 {
    match algorithm(spki) {
        Some(KeyAlgorithm::MlDsa(_) | KeyAlgorithm::MlKem(_)) => 150_000,
        Some(KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss) => 200_000,
        Some(KeyAlgorithm::Ed448 | KeyAlgorithm::X448) => 40_000,
        Some(KeyAlgorithm::Ed25519 | KeyAlgorithm::X25519) => 5_000,
        _ => 1_000,
    }
}

/// The estimated cost of checking one signature with the key in `spki`.
pub(crate) fn signature_cost(spki: &[u8]) -> u64 {
    let Ok(info) = SubjectPublicKeyInfo::from_der(spki) else {
        return 1_000;
    };
    let key = info.subject_public_key.as_bytes();
    match KeyAlgorithm::from_oid(info.algorithm.oid()) {
        Some(KeyAlgorithm::Ed25519 | KeyAlgorithm::MlDsa(_)) => 150_000,
        Some(KeyAlgorithm::Ed448) => 500_000,
        Some(KeyAlgorithm::SlhDsa(_)) => 4_000_000,
        // The point's length gives the curve: 65 octets for P-256, 97 for
        // P-384, 133 for P-521 uncompressed.
        Some(KeyAlgorithm::Ec) => match key.len() {
            0..=65 => 200_000,
            66..=97 => 700_000,
            _ => 1_200_000,
        },
        Some(KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss) => rsa_cost(key),
        _ => 1_000,
    }
}

/// A modular exponentiation costs a squaring per exponent bit, each
/// growing with the square of the modulus: 45 us for a 2048-bit modulus
/// and e = 65537, scaled from there.
fn rsa_cost(key: &[u8]) -> u64 {
    let bits = |integer: &Integer<'_>| {
        let magnitude = integer.as_bytes();
        let skip = magnitude.iter().take_while(|&&octet| octet == 0).count();
        magnitude.get(skip).map_or(0, |top| {
            let rest = u64::try_from(magnitude.len() - skip - 1).unwrap_or(u64::MAX);
            rest.saturating_mul(8)
                .saturating_add(u64::from(8 - top.leading_zeros()))
        })
    };
    let mut reader = Reader::new(key);
    let Ok(mut fields) = reader.read_sequence() else {
        return 45_000;
    };
    let (Ok(modulus), Ok(exponent)) = (fields.read::<Integer<'_>>(), fields.read::<Integer<'_>>())
    else {
        return 45_000;
    };
    let modulus = bits(&modulus).max(2048);
    let exponent = bits(&exponent).max(17);
    45_000u64
        .saturating_mul(modulus)
        .saturating_mul(modulus)
        .saturating_mul(exponent)
        / (2048 * 2048 * 17)
}

fn algorithm(spki: &[u8]) -> Option<KeyAlgorithm> {
    let info = SubjectPublicKeyInfo::from_der(spki).ok()?;
    KeyAlgorithm::from_oid(info.algorithm.oid())
}

#[cfg(test)]
mod tests {
    use super::{Budget, Exhausted, WORK_LIMIT};

    #[test]
    fn the_budget_runs_out_once_and_stays_out() {
        let mut budget = Budget::new();
        assert_eq!(budget.spend(WORK_LIMIT - 1), Ok(()));
        assert_eq!(budget.spend(2), Err(Exhausted));
        assert!(budget.exhausted());
        assert_eq!(budget.spend(0), Err(Exhausted));
        assert!(!budget.spend_on_ranking(0));
    }

    #[test]
    fn ranking_spends_only_cheap_checks_within_its_share() {
        let mut budget = Budget::new();
        assert!(!budget.spend_on_ranking(5_000_001));
        assert!(budget.spend_on_ranking(5_000_000));
        let mut spent = 5_000_000u64;
        while budget.spend_on_ranking(1_000_000) {
            spent += 1_000_000;
        }
        assert!(spent <= 1 << 25);
        assert!(!budget.exhausted());
    }
}
