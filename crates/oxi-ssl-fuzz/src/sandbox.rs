//! The directory a target runs in: read-only, holding only the files its
//! row names, and made fresh for every child.
//!
//! A child's working directory is its sandbox, and the variable [`MARKER`]
//! names it. A target that runs commands which open files by relative path
//! runs them only when [`inside`] says the process is in a sandbox, so a
//! replay, a test, or a coverage run started anywhere else never writes
//! into a checkout.

use std::io;
use std::path::{Path, PathBuf};

/// The variable that names the sandbox a process runs in.
pub const MARKER: &str = "OXI_SSL_FUZZ_SANDBOX";

/// A sandbox directory, removed when dropped.
#[derive(Debug)]
pub struct Sandbox {
    path: PathBuf,
}

impl Sandbox {
    /// Makes `path` afresh, copies into it each file of `files` (pairs of a
    /// directory under `root` and a pattern of its files, which keep the
    /// directory's last component), and makes it read-only.
    ///
    /// # Errors
    ///
    /// When the directory cannot be made or a file cannot be copied.
    pub fn create(path: &Path, root: &Path, files: &[(&str, &str)]) -> io::Result<Self> {
        if path.exists() {
            set_writable(path)?;
            std::fs::remove_dir_all(path)?;
        }
        std::fs::create_dir_all(path)?;
        let path = path.canonicalize()?;
        for (dir, pattern) in files {
            let source = root.join(dir);
            let into = path.join(source.file_name().unwrap_or_default());
            std::fs::create_dir_all(&into)?;
            for file in crate::seeds::glob(&source, pattern) {
                std::fs::copy(&file, into.join(file.file_name().unwrap_or_default()))?;
            }
        }
        set_read_only(&path)?;
        Ok(Self { path })
    }

    /// The directory, canonical.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if set_writable(&self.path).is_ok() {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Whether this process runs in a sandbox: [`MARKER`] names its working
/// directory.
pub fn inside() -> bool {
    match (std::env::var_os(MARKER), std::env::current_dir()) {
        (Some(marked), Ok(here)) => Path::new(&marked) == here,
        _ => false,
    }
}

fn set_read_only(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            set_read_only(&entry?.path())?;
        }
    }
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(path, permissions)
}

fn set_writable(path: &Path) -> io::Result<()> {
    let mut permissions = std::fs::metadata(path)?.permissions();
    #[cfg(unix)]
    std::os::unix::fs::PermissionsExt::set_mode(
        &mut permissions,
        if path.is_dir() { 0o755 } else { 0o644 },
    );
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions)?;
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            set_writable(&entry?.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Sandbox, inside};

    #[test]
    fn a_sandbox_is_read_only_and_goes_when_dropped() {
        let path =
            std::env::temp_dir().join(format!("oxi-ssl-fuzz-sandbox-{}", std::process::id()));
        let sandbox = Sandbox::create(&path, &crate::repository_root(), &[]).expect("sandbox");
        assert!(std::fs::write(sandbox.path().join("x"), b"x").is_err());
        drop(sandbox);
        assert!(!path.exists());
    }

    #[test]
    fn a_test_process_is_not_inside_a_sandbox() {
        assert!(!inside());
    }
}
