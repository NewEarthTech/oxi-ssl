//! Path validation with CRL checks, over the fixed chain of the 4.1.1
//! revocation fixtures and fuzzed CRLs that the target signs with that
//! chain's keys.
//!
//! The chain is `x509-crl/revocation/basic/good`'s: a root, an
//! intermediate, and a leaf, all Ed25519, the root and intermediate keys
//! made by `scripts/x509-crl-fixtures.sh` from 32 bytes counting up from
//! 10 and from 20. Two other leaves of the same intermediate can stand in
//! for it: `scope/dp-match`'s, with a CRL distribution point, and
//! `delta/certificate-freshest`'s, with a freshest CRL.
//!
//! The input is DER elements, read in order:
//!
//! - `[0] { TBSCertList }`: the TBSCertList signed with the root's key;
//! - `[1] { TBSCertList }`: the same with the intermediate's;
//! - a SEQUENCE: a CRL as it stands;
//! - `[2]` primitive: the options. The bits of the first byte set
//!   `-crl_check_all` over `-crl_check`, `-use_deltas`, `-extended_crl`,
//!   `-ignore_critical`, `-no_check_time`, `-partial_chain`, a report with
//!   `verify_report` beside `verify`, and `-verify_hostname
//!   other.example`; the next byte picks the leaf; the four after it, a
//!   signed count of seconds, move the time from the fixtures' 1780272000;
//!   and the next, when present and not zero, names a `-purpose`.
//!
//! The CRLs go into the trust store before the root, as `-CRLfile` puts
//! them. The seeds are the fixtures' own cases on this chain, each CRL
//! signed by one of its keys turned back into its TBSCertList, and their
//! options read from `verdicts.tsv`.

use std::sync::OnceLock;

use oxi_ssl_asn1::{Reader, Tag, Writer};
use oxi_ssl_pkcs::KeyAlgorithm;
use oxi_ssl_pkey::ed25519::SigningKey;
use oxi_ssl_x509::{
    Algorithm, Certificate, CertificateRevocationList, Continuation, CrlCheck, Purpose,
    ReferenceIdentity, SignatureAlgorithm, TrustStore, VerifyOptions, date_time_from_unix, verify,
    verify_report,
};

use super::Outcome;
use super::x509::signed;

/// The fixtures' validation time, `-attime 1780272000`.
const ATTIME: i64 = 1_780_272_000;

/// Where the fixtures live, under the repository root.
const FIXTURES: &str = "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl";

macro_rules! fixture {
    ($path:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/",
            $path
        ))
        .as_slice()
    };
}

/// The leaves a run can verify, with the case folder each comes from.
const LEAVES: [(&str, &[u8]); 3] = [
    ("basic/good", fixture!("basic/good/leaf.pem")),
    ("scope/dp-match", fixture!("scope/dp-match/leaf.pem")),
    (
        "delta/certificate-freshest",
        fixture!("delta/certificate-freshest/leaf.pem"),
    ),
];

const ROOT: &[u8] = fixture!("basic/good/trusted.pem");
const INTERMEDIATE: &[u8] = fixture!("basic/good/untrusted.pem");

/// The key `scripts/x509-crl-fixtures.sh` makes from `start`: 32 bytes
/// counting up from it.
fn fixture_key(start: u8) -> SigningKey {
    SigningKey::from_seed(&core::array::from_fn(|i| start.wrapping_add(i as u8)))
}

struct Chain {
    root: Certificate,
    intermediate: Certificate,
    leaves: Vec<Certificate>,
    root_key: SigningKey,
    intermediate_key: SigningKey,
    algorithm: SignatureAlgorithm,
}

fn chain() -> Option<&'static Chain> {
    static CHAIN: OnceLock<Option<Chain>> = OnceLock::new();
    CHAIN
        .get_or_init(|| {
            Some(Chain {
                root: Certificate::from_pem(ROOT).ok()?,
                intermediate: Certificate::from_pem(INTERMEDIATE).ok()?,
                leaves: LEAVES
                    .iter()
                    .map(|(_, pem)| Certificate::from_pem(pem).ok())
                    .collect::<Option<_>>()?,
                root_key: fixture_key(10),
                intermediate_key: fixture_key(20),
                algorithm: Algorithm::for_key(KeyAlgorithm::Ed25519, None)?.into(),
            })
        })
        .as_ref()
}

/// The purposes `-purpose` names, in the order the options byte counts
/// them from 1.
const PURPOSES: [Purpose; 10] = [
    Purpose::SslClient,
    Purpose::SslServer,
    Purpose::NsSslServer,
    Purpose::SmimeSign,
    Purpose::SmimeEncrypt,
    Purpose::CrlSign,
    Purpose::OcspHelper,
    Purpose::TimestampSign,
    Purpose::CodeSign,
    Purpose::Any,
];

/// What the options element sets.
struct Run {
    options: VerifyOptions,
    report: bool,
    leaf: usize,
}

fn options(bytes: &[u8]) -> Option<Run> {
    let flags = bytes.first().copied().unwrap_or(1);
    let seconds = bytes
        .get(2..6)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map_or(0, |bytes| i64::from(i32::from_be_bytes(bytes)));
    let mut options = VerifyOptions::new(date_time_from_unix(ATTIME + seconds).ok()?);
    options.crl_check = if flags & 1 != 0 {
        CrlCheck::All
    } else {
        CrlCheck::Target
    };
    options.use_deltas = flags & 2 != 0;
    options.extended_crl = flags & 4 != 0;
    options.ignore_critical = flags & 8 != 0;
    options.no_check_time = flags & 16 != 0;
    options.partial_chain = flags & 32 != 0;
    if flags & 128 != 0 {
        options
            .identities
            .extend(ReferenceIdentity::dns("other.example").ok());
    }
    options.purpose = match bytes.get(6) {
        Some(&index) if index != 0 => PURPOSES
            .get(usize::from(index - 1) % PURPOSES.len())
            .copied(),
        _ => None,
    };
    Some(Run {
        options,
        report: flags & 64 != 0,
        leaf: usize::from(bytes.get(1).copied().unwrap_or(0)) % LEAVES.len(),
    })
}

/// `tbs` signed with `key`, as a CRL.
fn sign(chain: &Chain, key: &SigningKey, tbs: &[u8]) -> Option<CertificateRevocationList> {
    let der = signed(tbs, &chain.algorithm, &key.sign(tbs))?;
    CertificateRevocationList::from_der(&der).ok()
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let Some(chain) = chain() else {
        return Outcome::Rejected;
    };
    let mut store = TrustStore::new();
    let mut run = None;
    let mut reader = Reader::new(input);
    while let Ok(element) = reader.read_element() {
        let tag = element.tag();
        let crl = if tag == Tag::context_constructed(0) {
            sign(chain, &chain.root_key, element.contents())
        } else if tag == Tag::context_constructed(1) {
            sign(chain, &chain.intermediate_key, element.contents())
        } else if tag == Tag::SEQUENCE {
            let mut writer = Writer::new();
            writer.element(tag, element.contents());
            CertificateRevocationList::from_der(&writer.into_vec()).ok()
        } else {
            if tag == Tag::context(2) && run.is_none() {
                run = options(element.contents());
            }
            None
        };
        if let Some(crl) = crl {
            store.add_crl(crl);
        }
    }
    let Some(Run {
        options,
        report,
        leaf,
    }) = run.or_else(|| options(&[]))
    else {
        return Outcome::Rejected;
    };
    store.add(chain.root.clone());
    let target = &chain.leaves[leaf];
    let intermediates = core::slice::from_ref(&chain.intermediate);
    let result = verify(target, intermediates, &store, &options);
    if !report {
        return Outcome::Accepted;
    }
    let report = verify_report(
        target,
        intermediates,
        &store,
        &options,
        Continuation::Verify,
    );
    for event in report.events() {
        let _ = report.certificate(event);
    }
    let first = report.errors().next().copied();
    if first != result.as_ref().err().copied() || report.result() != &result {
        return Outcome::Mismatch(format!(
            "verify_report's first error {first:?} is not verify's {:?}",
            result.err()
        ));
    }
    Outcome::Accepted
}

/// The fixtures' cases on this chain, one seed for each line of
/// `verdicts.tsv`: its options, then each `-CRLfile`'s CRLs in order, each
/// signed by the root or the intermediate as its TBSCertList under `[0]`
/// or `[1]`, and any other as it stands.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let Some(chain) = chain() else {
        return Vec::new();
    };
    let root = crate::repository_root().join(FIXTURES);
    let Ok(verdicts) = std::fs::read_to_string(root.join("verdicts.tsv")) else {
        return Vec::new();
    };
    let root_key = chain.root.public_key().ok();
    let intermediate_key = chain.intermediate.public_key().ok();
    let mut seeds = Vec::new();
    for line in verdicts.lines() {
        let mut fields = line.split('\t');
        let (Some(case), Some(args)) = (fields.next(), fields.next()) else {
            continue;
        };
        let dir = root.join(case);
        let read = |name: &str| std::fs::read(dir.join(name)).unwrap_or_default();
        let Some(leaf) = LEAVES.iter().position(|(_, pem)| read("leaf.pem") == *pem) else {
            continue;
        };
        if read("trusted.pem") != ROOT || read("untrusted.pem") != INTERMEDIATE {
            continue;
        }
        let args: Vec<&str> = args.split(' ').collect();
        let flag = |name: &str| args.contains(&name);
        let flags = u8::from(flag("-crl_check_all"))
            | u8::from(flag("-use_deltas")) << 1
            | u8::from(flag("-extended_crl")) << 2
            | u8::from(flag("-ignore_critical")) << 3
            | u8::from(flag("-no_check_time")) << 4
            | u8::from(flag("-partial_chain")) << 5
            | u8::from(flag("-verify_hostname")) << 7;
        let value = |name: &str| {
            args.windows(2)
                .find(|pair| pair[0] == name)
                .map(|pair| pair[1])
        };
        let seconds = value("-attime")
            .and_then(|time| time.parse::<i64>().ok())
            .and_then(|time| i32::try_from(time - ATTIME).ok())
            .unwrap_or(0);
        let purpose = value("-purpose")
            .and_then(Purpose::from_name)
            .and_then(|purpose| PURPOSES.iter().position(|known| *known == purpose))
            .map_or(0, |index| index as u8 + 1);
        let mut options = vec![flags, leaf as u8];
        options.extend_from_slice(&seconds.to_be_bytes());
        options.push(purpose);
        let mut writer = Writer::new();
        writer.element(Tag::context(2), &options);
        for file in args
            .windows(2)
            .filter(|pair| pair[0] == "-CRLfile")
            .map(|pair| pair[1])
        {
            let Ok(crls) = CertificateRevocationList::from_pem_all(&read(file)) else {
                continue;
            };
            for crl in crls {
                let by = |key: &Option<oxi_ssl_pkcs::PublicKey>| {
                    key.as_ref()
                        .is_some_and(|key| crl.verify_signature(key).is_ok())
                };
                let tbs = crl.tbs_der();
                if by(&root_key) {
                    writer.constructed(Tag::context_constructed(0), |w| element(w, tbs));
                } else if by(&intermediate_key) {
                    writer.constructed(Tag::context_constructed(1), |w| element(w, tbs));
                } else {
                    element(&mut writer, crl.to_der());
                }
            }
        }
        seeds.push(writer.into_vec());
        if flags & 1 == 0 {
            let mut report = seeds.last().cloned().unwrap_or_default();
            if let Some(byte) = report.get_mut(2) {
                *byte |= 64;
            }
            seeds.push(report);
        }
    }
    seeds
}

/// Writes `der`, one whole element, into `writer`.
fn element(writer: &mut Writer, der: &[u8]) {
    if let Ok(element) = Reader::new(der).read_element() {
        writer.element(element.tag(), element.contents());
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_pkcs::PrivateKey;

    use super::{chain, fixture_key, run, seeds};
    use crate::targets::Outcome;

    #[test]
    fn the_fixture_keys_are_the_chains() {
        let chain = chain().expect("chain");
        let key = |start| Some(PrivateKey::from(fixture_key(start)).public_key());
        assert_eq!(chain.root.public_key().ok(), key(10));
        assert_eq!(chain.intermediate.public_key().ok(), key(20));
    }

    #[test]
    fn the_seeds_resign_the_fixture_crls() {
        let seeds = seeds();
        assert!(seeds.len() > 100, "{} seeds", seeds.len());
        let signed = seeds.iter().filter(|seed| seed.contains(&0xa1)).count();
        assert!(signed > 50, "{signed} seeds with a signed CRL");
        for seed in &seeds {
            assert_eq!(run(seed), Outcome::Accepted);
        }
    }
}
