//! Finds seed files from patterns such as `vectors/keys/*/priv*.der`.

use std::path::{Path, PathBuf};

/// Whether `name` matches `pattern`, where `*` matches any run of
/// characters.
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((head, tail)) => {
            let Some(rest) = name.strip_prefix(head) else {
                return false;
            };
            (0..=rest.len())
                .filter(|&at| rest.is_char_boundary(at))
                .any(|at| matches(tail, &rest[at..]))
        }
    }
}

/// The regular files under `root` that match `pattern`, sorted. Each `/`
/// separated component of the pattern matches one path component.
pub fn glob(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut found = vec![root.to_path_buf()];
    let components: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    for (index, component) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        let mut next = Vec::new();
        for dir in &found {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                let wanted = if last { kind.is_file() } else { kind.is_dir() };
                if wanted && matches(component, name) {
                    next.push(entry.path());
                }
            }
        }
        found = next;
    }
    if components.is_empty() {
        found.clear();
    }
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::{glob, matches};
    use std::path::Path;

    #[test]
    fn star_matches_any_run() {
        assert!(matches("priv*.der", "priv-seed-only.der"));
        assert!(matches("*", ""));
        assert!(!matches("priv*.der", "pub.der"));
    }

    #[test]
    fn patterns_find_the_oracle_key_files() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let found = glob(
            &root,
            "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/keys/*/pub.der",
        );
        assert!(found.len() > 20, "{} files", found.len());
    }
}
