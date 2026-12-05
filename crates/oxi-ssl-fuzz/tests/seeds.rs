//! Every seed and every committed corpus input runs through its target in
//! this process with no panic and no round-trip mismatch.

#![forbid(unsafe_code)]

use oxi_ssl_fuzz::seeds::glob;
use oxi_ssl_fuzz::targets::{Outcome, TARGETS};

#[test]
fn every_seed_runs_clean_through_its_target() {
    let root = oxi_ssl_fuzz::repository_root();
    for target in TARGETS {
        let files: Vec<_> = target
            .seeds
            .iter()
            .flat_map(|pattern| glob(&root, pattern))
            .collect();
        assert!(!files.is_empty(), "{} has no seeds", target.name);
        for file in files {
            let input = std::fs::read(&file).expect("seed file");
            let outcome = (target.run)(&input);
            assert!(
                !matches!(outcome, Outcome::Mismatch(_)),
                "{}: {}: {outcome:?}",
                target.name,
                file.display()
            );
        }
    }
}

#[test]
fn every_target_accepts_some_seed() {
    let root = oxi_ssl_fuzz::repository_root();
    for target in TARGETS {
        let accepted = target
            .seeds
            .iter()
            .flat_map(|pattern| glob(&root, pattern))
            .filter_map(|file| std::fs::read(file).ok())
            .any(|input| (target.run)(&input) == Outcome::Accepted);
        assert!(accepted, "{} accepts none of its seeds", target.name);
    }
}
