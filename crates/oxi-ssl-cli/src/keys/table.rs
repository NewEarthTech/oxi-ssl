//! The key algorithms the commands accept: one row each, built on the
//! algorithms `oxi-ssl-pkcs` registers.
//!
//! A row names the [`KeyAlgorithm`] its keys belong to, the object
//! identifier and names `openssl list` prints for it, and the operations
//! `pkeyutl` and `dgst` run with its keys. A name typed on the command line
//! is looked up through [`KeyAlgorithm::from_name`], which knows every alias
//! the oracle accepts, so adding an algorithm is a row here and its
//! implementation in the module that runs the operation.

use oxi_ssl::pkcs::KeyAlgorithm;
use oxi_ssl::pkey::{ml_dsa, ml_kem, slh_dsa};

/// What `pkeyutl` and `dgst` can do with a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// `pkeyutl -encap` and `-decap`.
    Kem,
    /// `pkeyutl -sign` and `-verify`, and `dgst -sign` and `-verify`.
    Sign,
    /// `pkeyutl -derive`.
    Derive,
}

/// One key algorithm the commands accept.
#[derive(Clone, Copy, Debug)]
pub struct KeyType {
    /// The algorithm in `oxi-ssl-pkcs`.
    pub algorithm: KeyAlgorithm,
    /// What `openssl list` prints between the braces: the object identifier,
    /// then the names, ordered without regard to case.
    pub ids: &'static str,
    /// The operations its keys take part in.
    pub operations: &'static [Operation],
}

const KEM: &[Operation] = &[Operation::Kem];
const SIGN: &[Operation] = &[Operation::Sign];
const DERIVE: &[Operation] = &[Operation::Derive];
const SIGN_AND_DERIVE: &[Operation] = &[Operation::Sign, Operation::Derive];

const fn row(
    algorithm: KeyAlgorithm,
    ids: &'static str,
    operations: &'static [Operation],
) -> KeyType {
    KeyType {
        algorithm,
        ids,
        operations,
    }
}

/// Every key algorithm, in the order `openssl list -public-key-algorithms`
/// prints its key managers.
pub const KEY_TYPES: &[KeyType] = &[
    row(
        KeyAlgorithm::RsaPss,
        "1.2.840.113549.1.1.10, RSA-PSS, RSASSA-PSS, rsassaPss",
        SIGN,
    ),
    row(
        KeyAlgorithm::Rsa,
        "1.2.840.113549.1.1.1, 2.5.8.1.1, RSA, rsaEncryption",
        SIGN,
    ),
    row(
        KeyAlgorithm::Dh,
        "1.2.840.113549.1.3.1, DH, dhKeyAgreement",
        DERIVE,
    ),
    row(
        KeyAlgorithm::Ec,
        "1.2.840.10045.2.1, EC, id-ecPublicKey",
        SIGN_AND_DERIVE,
    ),
    row(
        KeyAlgorithm::Dhx,
        "1.2.840.10046.2.1, dhpublicnumber, DHX, X9.42 DH",
        DERIVE,
    ),
    row(KeyAlgorithm::X25519, "1.3.101.110, X25519", DERIVE),
    row(KeyAlgorithm::X448, "1.3.101.111, X448", DERIVE),
    row(KeyAlgorithm::Ed25519, "1.3.101.112, ED25519", SIGN),
    row(KeyAlgorithm::Ed448, "1.3.101.113, ED448", SIGN),
    row(
        KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44),
        "2.16.840.1.101.3.4.3.17, id-ml-dsa-44, ML-DSA-44, MLDSA44",
        SIGN,
    ),
    row(
        KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa65),
        "2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65, MLDSA65",
        SIGN,
    ),
    row(
        KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa87),
        "2.16.840.1.101.3.4.3.19, id-ml-dsa-87, ML-DSA-87, MLDSA87",
        SIGN,
    ),
    row(
        KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512),
        "2.16.840.1.101.3.4.4.1, id-alg-ml-kem-512, ML-KEM-512, MLKEM512",
        KEM,
    ),
    row(
        KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem768),
        "2.16.840.1.101.3.4.4.2, id-alg-ml-kem-768, ML-KEM-768, MLKEM768",
        KEM,
    ),
    row(
        KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem1024),
        "2.16.840.1.101.3.4.4.3, id-alg-ml-kem-1024, ML-KEM-1024, MLKEM1024",
        KEM,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_128s),
        "2.16.840.1.101.3.4.3.20, id-slh-dsa-sha2-128s, SLH-DSA-SHA2-128s",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_128f),
        "2.16.840.1.101.3.4.3.21, id-slh-dsa-sha2-128f, SLH-DSA-SHA2-128f",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_192s),
        "2.16.840.1.101.3.4.3.22, id-slh-dsa-sha2-192s, SLH-DSA-SHA2-192s",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_192f),
        "2.16.840.1.101.3.4.3.23, id-slh-dsa-sha2-192f, SLH-DSA-SHA2-192f",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_256s),
        "2.16.840.1.101.3.4.3.24, id-slh-dsa-sha2-256s, SLH-DSA-SHA2-256s",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Sha2_256f),
        "2.16.840.1.101.3.4.3.25, id-slh-dsa-sha2-256f, SLH-DSA-SHA2-256f",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake128s),
        "2.16.840.1.101.3.4.3.26, id-slh-dsa-shake-128s, SLH-DSA-SHAKE-128s",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake128f),
        "2.16.840.1.101.3.4.3.27, id-slh-dsa-shake-128f, SLH-DSA-SHAKE-128f",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake192s),
        "2.16.840.1.101.3.4.3.28, id-slh-dsa-shake-192s, SLH-DSA-SHAKE-192s",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake192f),
        "2.16.840.1.101.3.4.3.29, id-slh-dsa-shake-192f, SLH-DSA-SHAKE-192f",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake256s),
        "2.16.840.1.101.3.4.3.30, id-slh-dsa-shake-256s, SLH-DSA-SHAKE-256s",
        SIGN,
    ),
    row(
        KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake256f),
        "2.16.840.1.101.3.4.3.31, id-slh-dsa-shake-256f, SLH-DSA-SHAKE-256f",
        SIGN,
    ),
];

impl KeyType {
    /// The row of the algorithm a name, alias, or dotted object identifier
    /// names, in any letter case.
    pub fn find(name: &str) -> Option<&'static Self> {
        KeyAlgorithm::from_name(name).and_then(Self::of)
    }

    /// The row of `algorithm`.
    pub fn of(algorithm: KeyAlgorithm) -> Option<&'static Self> {
        KEY_TYPES.iter().find(|row| row.algorithm == algorithm)
    }

    /// Whether its keys take part in `operation`.
    pub fn can(&self, operation: Operation) -> bool {
        self.operations.contains(&operation)
    }

    /// The name the oracle prints for it, such as `ML-DSA-65`.
    pub fn name(&self) -> &'static str {
        self.algorithm.name()
    }

    /// What `list` calls its key manager, `OpenSSL ... implementation`:
    /// the name, but `PKCS#3 DH` and `X9.42 DH` for DH and DHX.
    pub fn manager(&self) -> &'static str {
        match self.algorithm {
            KeyAlgorithm::Dh => "PKCS#3 DH",
            KeyAlgorithm::Dhx => "X9.42 DH",
            _ => self.name(),
        }
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::KeyAlgorithm;

    use super::{KEY_TYPES, KeyType};

    #[test]
    fn every_registered_algorithm_has_one_row() {
        let missing: Vec<KeyAlgorithm> = KeyAlgorithm::all()
            .filter(|algorithm| {
                KEY_TYPES
                    .iter()
                    .filter(|r| r.algorithm == *algorithm)
                    .count()
                    != 1
            })
            .collect();
        assert_eq!(
            (missing.as_slice(), KEY_TYPES.len()),
            (&[][..], KeyAlgorithm::all().count())
        );
    }

    /// Each name `list` prints for a row looks that row up again.
    #[test]
    fn every_listed_name_finds_its_row() {
        let mut checked = 0;
        for row in KEY_TYPES {
            for name in row.ids.split(", ") {
                assert_eq!(
                    KeyType::find(name).map(|found| found.algorithm),
                    Some(row.algorithm),
                    "{name}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 86);
    }

    /// The names after the identifier are in the oracle's order, which
    /// ignores case.
    #[test]
    fn listed_names_are_ordered_without_regard_to_case() {
        for row in KEY_TYPES {
            let names: Vec<String> = row
                .ids
                .split(", ")
                .skip(1)
                .map(str::to_ascii_lowercase)
                .collect();
            let mut sorted = names.clone();
            sorted.sort();
            assert_eq!(names, sorted, "{}", row.ids);
        }
    }

    #[test]
    fn names_ignore_case() {
        assert_eq!(
            KeyType::find("ml-dsa-44").map(KeyType::name),
            Some("ML-DSA-44")
        );
        assert_eq!(KeyType::find("FOO").map(KeyType::name), None);
    }
}
