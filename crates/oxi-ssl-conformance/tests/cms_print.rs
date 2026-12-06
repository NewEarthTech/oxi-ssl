//! `ContentInfo::print` against both oracles' `openssl cms -cmsout
//! -print` text for every message `scripts/cms-fixtures.sh` printed
//! (`cms/print/`): every content type, every recipient kind, certificates,
//! CRLs, and attributes of every value type the fixtures hold.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::cms::ContentInfo;
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];

/// The message a print file names: the components of its path under `dir`,
/// separated by `_`.
fn message(dir: &Path, print: &Path) -> Option<PathBuf> {
    let path = print
        .file_stem()?
        .to_str()?
        .split('_')
        .fold(dir.to_path_buf(), |path, part| path.join(part));
    path.exists().then_some(path)
}

#[test]
fn printing_matches_both_oracles() {
    for version in VERSIONS {
        let dir = vectors_dir().join("oracle").join(version).join("cms");
        let mut prints: Vec<PathBuf> = fs::read_dir(dir.join("print"))
            .expect("print folder")
            .map(|entry| entry.expect("entry").path())
            .collect();
        prints.sort();
        let mut failures = Vec::new();
        let mut matched = 0;
        for print in &prints {
            let path = message(&dir, print)
                .unwrap_or_else(|| panic!("no message for {}", print.display()));
            let bytes = fs::read(&path).expect("message");
            let message = if path.extension().is_some_and(|e| e == "pem") {
                ContentInfo::from_pem(&bytes)
            } else {
                ContentInfo::from_ber(&bytes)
            }
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let ours = message.print().expect("prints");
            let theirs = fs::read(print).expect("print text");
            if ours == theirs {
                matched += 1;
                continue;
            }
            let ours = String::from_utf8_lossy(&ours);
            let theirs = String::from_utf8_lossy(&theirs);
            let line = ours
                .lines()
                .zip(theirs.lines())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| ours.lines().count().min(theirs.lines().count()));
            failures.push(format!(
                "{version} {}: line {}\n  ours:   {:?}\n  theirs: {:?}",
                path.display(),
                line + 1,
                ours.lines().nth(line).unwrap_or("<end>"),
                theirs.lines().nth(line).unwrap_or("<end>")
            ));
        }
        assert!(
            failures.is_empty(),
            "{} of {} differ:\n{}",
            failures.len(),
            prints.len(),
            failures.join("\n")
        );
        eprintln!("{version}: {matched} cms -print texts equal byte for byte");
    }
}
