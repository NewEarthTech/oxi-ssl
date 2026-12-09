//! `s_server -WWW` and `-HTTP`: files from the folder the server started
//! in, to whoever completes a handshake and asks.
//!
//! A request is the first line that starts with `GET /`; the name runs
//! from there to the first space. The answers are the oracle's
//! (docs/research/cli-s-client-server.md, "Files"), each after the head
//! `HTTP/1.0 200 ok` and `Content-type: text/plain` but the file itself:
//! a line with no space after the name is `an invalid file name`; a name
//! with `..` or `:` is refused, shown up to its first `:`; one that starts
//! with `/` is `an invalid path`; a folder is `a directory`; and a file
//! that does not open is `Error opening`. `-WWW` sends a file after a head
//! of its own, `text/html` for the extensions `html`, `htm` and `php`, and
//! answers `/stats` with the status page; `-HTTP` sends the file as it is,
//! its own head included.
//!
//! Every name stays inside the folder. The checks above refuse a name that
//! climbs out of it, and before any call to the file system a name that
//! is not plain parts and `.` on this system (a Windows drive, UNC or
//! verbatim prefix, which would replace the folder when joined to it) is
//! answered as a file that does not open. So is a name whose real path,
//! every link resolved, lies outside the folder, which both oracles follow
//! and serve, and one that is not a regular file there, such as a FIFO,
//! whose open blocks both oracles for good. The file is opened only then,
//! without blocking, and served only when, where the system tells, it is
//! the file that real path named.

use std::fs::{File, Metadata};
use std::path::{Component, Path, PathBuf};

use super::plain::c_str;

/// The head of every answer but a file's under `-HTTP`.
pub const TEXT_HEAD: &[u8] = b"HTTP/1.0 200 ok\r\nContent-type: text/plain\r\n\r\n";
/// `-WWW`'s head for an HTML file.
pub const HTML_HEAD: &[u8] = b"HTTP/1.0 200 ok\r\nContent-type: text/html\r\n\r\n";

/// The most bytes one request line holds: the oracle reads lines into a
/// 16 KiB buffer with its terminating NUL, so a longer line is cut there.
pub const LINE: usize = 16 * 1024 - 1;

/// How files are served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `-WWW`: the server writes the head.
    Www,
    /// `-HTTP`: the file holds its own head.
    Http,
}

/// The folder files are served from.
#[derive(Debug)]
pub struct Root {
    /// As the server names it.
    folder: PathBuf,
    /// With every link resolved.
    real: PathBuf,
}

impl Root {
    /// The folder `folder`, whose real path must resolve.
    ///
    /// # Errors
    ///
    /// When the folder's real path does not resolve.
    pub fn new(folder: PathBuf) -> std::io::Result<Self> {
        let real = std::fs::canonicalize(&folder)?;
        Ok(Self { folder, real })
    }
}

/// The answer to a request.
#[derive(Debug)]
pub enum Answer {
    /// `-WWW`'s `/stats`: the status page `-www` sends.
    Stats,
    /// The text to send after [`TEXT_HEAD`].
    Refused(Vec<u8>),
    /// A file to send after `head`, logged on stderr as `FILE:name`.
    File {
        /// The head to send first: none under `-HTTP`.
        head: &'static [u8],
        /// The file, open.
        file: File,
        /// The name as requested.
        name: Vec<u8>,
    },
}

/// Whether `line` asks for a file.
pub fn is_request(line: &[u8]) -> bool {
    line.starts_with(b"GET /")
}

/// The answer to the request `line`, which [`is_request`] took, from
/// `root`; `binary` is `-http_server_binmode`, which changes the mode the
/// oracle's error line names.
pub fn answer(mode: Mode, root: &Root, line: &[u8], binary: bool) -> Answer {
    let rest = c_str(line.get(5..).unwrap_or_default());
    let quoted = |name: &[u8], what: &[u8]| [b"'".as_slice(), name, b"' ", what, b"\r\n"].concat();
    let Some(space) = rest.iter().position(|&byte| byte == b' ') else {
        return Answer::Refused(quoted(rest, b"is an invalid file name"));
    };
    let name = rest.get(..space).unwrap_or_default();
    if mode == Mode::Www && name == b"stats" {
        return Answer::Stats;
    }
    let colon = name.iter().position(|&byte| byte == b':');
    if colon.is_some() || name.windows(2).any(|pair| pair == b"..") {
        let shown = name.get(..colon.unwrap_or(name.len())).unwrap_or_default();
        return Answer::Refused(quoted(shown, b"contains '..' or ':'"));
    }
    if name.first() == Some(&b'/') {
        return Answer::Refused(quoted(name, b"is an invalid path"));
    }
    let opening = || {
        let mode: &[u8] = if binary { b"rb" } else { b"r" };
        Answer::Refused(
            [
                b"Error opening '".as_slice(),
                name,
                b"' mode='",
                mode,
                b"'\r\n",
            ]
            .concat(),
        )
    };
    let relative = crate::opts::path(name);
    if name.is_empty() || !plain(&relative) {
        return opening();
    }
    let Ok(real) = std::fs::canonicalize(root.folder.join(&relative)) else {
        return opening();
    };
    if !real.starts_with(&root.real) {
        return opening();
    }
    let Ok(meta) = std::fs::metadata(&real) else {
        return opening();
    };
    if meta.is_dir() {
        return Answer::Refused(quoted(name, b"is a directory"));
    }
    if !meta.is_file() {
        return opening();
    }
    let Ok(file) = open(&real) else {
        return opening();
    };
    if !same_file(&meta, &file) {
        return opening();
    }
    let head = match mode {
        Mode::Http => b"".as_slice(),
        Mode::Www if html(name) => HTML_HEAD,
        Mode::Www => TEXT_HEAD,
    };
    Answer::File {
        head,
        file,
        name: name.to_vec(),
    }
}

/// Whether `name`'s extension, after its last `.` but its first byte,
/// makes `-WWW` call it HTML.
fn html(name: &[u8]) -> bool {
    let Some(dot) = name
        .iter()
        .rposition(|&byte| byte == b'.')
        .filter(|&dot| dot > 0)
    else {
        return false;
    };
    matches!(name.get(dot + 1..), Some(b"html" | b"htm" | b"php"))
}

/// Whether `name` is plain parts and `.` as this system reads a path: no
/// prefix, root or `..`, so joined to the folder it stays under it.
fn plain(name: &Path) -> bool {
    name.components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
}

/// The target's `O_NONBLOCK`, so that a FIFO swapped in after the checks
/// does not block the open; none where this table does not know it.
#[cfg(unix)]
const O_NONBLOCK: i32 = if cfg!(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)) {
    0x4
} else if cfg!(any(target_os = "solaris", target_os = "illumos")) {
    0x80
} else if cfg!(not(any(target_os = "linux", target_os = "android"))) {
    0
} else if cfg!(any(target_arch = "mips", target_arch = "mips64")) {
    0x80
} else if cfg!(any(target_arch = "sparc", target_arch = "sparc64")) {
    0x4000
} else {
    0o4000
};

#[cfg(unix)]
fn open(real: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(real)
}

#[cfg(not(unix))]
fn open(real: &Path) -> std::io::Result<File> {
    File::open(real)
}

/// Whether `file` is the file `named` describes, so a link or file changed
/// between the checks and the open is caught.
#[cfg(unix)]
fn same_file(named: &Metadata, file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.metadata()
        .is_ok_and(|opened| named.dev() == opened.dev() && named.ino() == opened.ino())
}

#[cfg(not(unix))]
fn same_file(_named: &Metadata, _file: &File) -> bool {
    true
}

#[cfg(test)]
mod tests;
