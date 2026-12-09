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
//! climbs out of it, and a name that reaches a file outside it through a
//! symbolic link, which both oracles follow and serve, is answered as a
//! file that does not open: the file is opened first, and is served only
//! when its real path lies under the folder's and, where the system tells,
//! it is the same file the path names.

use std::fs::File;
use std::path::{Path, PathBuf};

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
    if name.is_empty() {
        return opening();
    }
    let path = root.folder.join(crate::opts::path(name));
    if std::fs::metadata(&path).is_ok_and(|meta| meta.is_dir()) {
        return Answer::Refused(quoted(name, b"is a directory"));
    }
    let Ok(file) = File::open(&path) else {
        return opening();
    };
    if !inside(root, &path, &file) {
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

/// Whether the file opened at `path` lies under `root`: its real path,
/// every link resolved, does, and where the system tells, the file opened
/// is the one that real path names, so a link changed between the two
/// steps is caught.
fn inside(root: &Root, path: &Path, file: &File) -> bool {
    let Ok(real) = std::fs::canonicalize(path) else {
        return false;
    };
    real.starts_with(&root.real) && same_file(&real, file)
}

#[cfg(unix)]
fn same_file(real: &Path, file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(real), file.metadata()) {
        (Ok(named), Ok(opened)) => named.dev() == opened.dev() && named.ino() == opened.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_file(_real: &Path, _file: &File) -> bool {
    true
}

#[cfg(test)]
mod tests;
