//! Every seed, every committed corpus input, and every seed a target makes
//! runs through its target in this process with no panic and no round-trip
//! mismatch.

#![forbid(unsafe_code)]

use oxi_ssl_fuzz::seeds::glob;
use oxi_ssl_fuzz::targets::{Outcome, TARGETS, Target};

/// The target's seed files and the seeds it makes, each with a name.
fn all_seeds(target: &Target) -> Vec<(String, Vec<u8>)> {
    let root = oxi_ssl_fuzz::repository_root();
    let files = target.seeds.iter().flat_map(|pattern| glob(&root, pattern));
    files
        .filter_map(|file| Some((file.display().to_string(), std::fs::read(&file).ok()?)))
        .chain(
            (target.generate)()
                .into_iter()
                .enumerate()
                .map(|(index, input)| (format!("generated seed {index}"), input)),
        )
        .collect()
}

#[test]
fn every_seed_runs_clean_through_its_target() {
    for target in TARGETS {
        let seeds = all_seeds(target);
        assert!(!seeds.is_empty(), "{} has no seeds", target.name);
        for (name, input) in seeds {
            let outcome = (target.run)(&input);
            assert!(
                !matches!(outcome, Outcome::Mismatch(_)),
                "{}: {name}: {outcome:?}",
                target.name
            );
        }
    }
}

#[test]
fn every_target_accepts_some_seed() {
    for target in TARGETS {
        let accepted = all_seeds(target)
            .into_iter()
            .any(|(_, input)| (target.run)(&input) == Outcome::Accepted);
        assert!(accepted, "{} accepts none of its seeds", target.name);
    }
}
