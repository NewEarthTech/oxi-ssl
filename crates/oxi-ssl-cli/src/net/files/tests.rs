//! The answers `-WWW` and `-HTTP` give, as the oracle gave them to the
//! same requests, and the folder's bounds, which the oracle does not keep.

use std::path::PathBuf;

use super::{Answer, HTML_HEAD, Mode, Root, TEXT_HEAD, answer, is_request};

/// A folder of its own for each test: `a.txt`, `b.html`, `c.php`, `sub/`
/// with `s.txt`, and beside the folder `secret.txt`.
fn folder(test: &str) -> (PathBuf, Root) {
    let base = std::env::temp_dir().join(format!("oxi-ssl-files-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(root.join("sub")).expect("folders");
    for (name, text) in [
        ("a.txt", "hello\n"),
        ("b.html", "<b>x</b>\n"),
        ("c.php", "php\n"),
        (".html", "dot\n"),
        ("sub/s.txt", "sub\n"),
    ] {
        std::fs::write(root.join(name), text).expect("writes");
    }
    std::fs::write(base.join("secret.txt"), "secret\n").expect("writes");
    let served = Root::new(root).expect("resolves");
    (base, served)
}

fn refused(answer: &Answer) -> Option<String> {
    match answer {
        Answer::Refused(text) => Some(String::from_utf8_lossy(text).into_owned()),
        _ => None,
    }
}

fn served(answer: Answer) -> Option<(&'static [u8], String, String)> {
    match answer {
        Answer::File {
            head,
            mut file,
            name,
        } => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut file, &mut text).expect("reads");
            Some((head, String::from_utf8_lossy(&name).into_owned(), text))
        }
        _ => None,
    }
}

#[test]
fn requests_are_lines_that_start_with_get_and_a_slash() {
    assert!(is_request(b"GET /a.txt HTTP/1.0\r\n"));
    for line in [
        &b"get /a.txt\r\n"[..],
        b"GET a.txt\r\n",
        b"GET  /a.txt\r\n",
        b"POST /a.txt\r\n",
        b"\r\n",
    ] {
        assert!(!is_request(line), "{line:?}");
    }
}

#[test]
fn answers_are_the_oracle_s() {
    let (base, root) = folder("answers");
    let ask = |line: &[u8]| answer(Mode::Www, &root, line, false);
    assert_eq!(
        served(ask(b"GET /a.txt HTTP/1.0\r\n")),
        Some((TEXT_HEAD, "a.txt".into(), "hello\n".into()))
    );
    assert_eq!(
        served(ask(b"GET /b.html x\r\n")).map(|s| s.0),
        Some(HTML_HEAD)
    );
    assert_eq!(
        served(ask(b"GET /c.php HTTP/1.0\r\n")).map(|s| s.0),
        Some(HTML_HEAD)
    );
    assert_eq!(
        served(ask(b"GET /.html HTTP/1.0\r\n")).map(|s| s.0),
        Some(TEXT_HEAD)
    );
    assert_eq!(
        served(ask(b"GET /./sub/s.txt HTTP/1.0\r\n")).map(|s| s.1),
        Some("./sub/s.txt".into())
    );
    assert!(matches!(ask(b"GET /stats HTTP/1.0\r\n"), Answer::Stats));
    for (line, text) in [
        (
            &b"GET /c.php\r\n"[..],
            "'c.php\r\n' is an invalid file name\r\n",
        ),
        (b"GET /a\0b HTTP/1.0\r\n", "'a' is an invalid file name\r\n"),
        (
            b"GET /../secret.txt HTTP/1.0\r\n",
            "'../secret.txt' contains '..' or ':'\r\n",
        ),
        (
            b"GET /sub/../a.txt HTTP/1.0\r\n",
            "'sub/../a.txt' contains '..' or ':'\r\n",
        ),
        (
            b"GET /x..y:z HTTP/1.0\r\n",
            "'x..y' contains '..' or ':'\r\n",
        ),
        (b"GET /x:y..z HTTP/1.0\r\n", "'x' contains '..' or ':'\r\n"),
        (b"GET /a:b HTTP/1.0\r\n", "'a' contains '..' or ':'\r\n"),
        (
            b"GET //etc/hostname HTTP/1.0\r\n",
            "'/etc/hostname' is an invalid path\r\n",
        ),
        (b"GET /sub HTTP/1.0\r\n", "'sub' is a directory\r\n"),
        (b"GET /sub/ HTTP/1.0\r\n", "'sub/' is a directory\r\n"),
        (b"GET /. HTTP/1.0\r\n", "'.' is a directory\r\n"),
        (b"GET / HTTP/1.0\r\n", "Error opening '' mode='r'\r\n"),
        (
            b"GET /none HTTP/1.0\r\n",
            "Error opening 'none' mode='r'\r\n",
        ),
        (
            b"GET /%2e%2e/secret.txt HTTP/1.0\r\n",
            "Error opening '%2e%2e/secret.txt' mode='r'\r\n",
        ),
    ] {
        assert_eq!(refused(&ask(line)).as_deref(), Some(text), "{line:?}");
    }
    assert_eq!(
        refused(&answer(Mode::Www, &root, b"GET /none x\r\n", true)).as_deref(),
        Some("Error opening 'none' mode='rb'\r\n")
    );
    let raw = answer(Mode::Http, &root, b"GET /a.txt HTTP/1.0\r\n", false);
    assert_eq!(
        served(raw).map(|s| s.0),
        Some(&b""[..]),
        "-HTTP sends no head"
    );
    assert_eq!(
        refused(&answer(
            Mode::Http,
            &root,
            b"GET /stats HTTP/1.0\r\n",
            false
        ))
        .as_deref(),
        Some("Error opening 'stats' mode='r'\r\n"),
        "-HTTP serves no status page"
    );
    let _ = std::fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn links_out_of_the_folder_are_not_followed() {
    let (base, root) = folder("links");
    let folder = base.join("root");
    std::os::unix::fs::symlink("../secret.txt", folder.join("link.txt")).expect("links");
    std::os::unix::fs::symlink("..", folder.join("up")).expect("links");
    std::os::unix::fs::symlink("sub/s.txt", folder.join("inner.txt")).expect("links");
    let ask = |line: &[u8]| answer(Mode::Www, &root, line, false);
    assert_eq!(
        refused(&ask(b"GET /link.txt HTTP/1.0\r\n")).as_deref(),
        Some("Error opening 'link.txt' mode='r'\r\n")
    );
    assert_eq!(
        refused(&ask(b"GET /up/secret.txt HTTP/1.0\r\n")).as_deref(),
        Some("Error opening 'up/secret.txt' mode='r'\r\n")
    );
    assert_eq!(
        served(ask(b"GET /inner.txt HTTP/1.0\r\n")).map(|s| s.2),
        Some("sub\n".into()),
        "a link that stays inside is followed"
    );
    let _ = std::fs::remove_dir_all(base);
}

/// The names a Windows path reads with a drive, UNC or verbatim prefix,
/// or a root, which joined to the folder would replace it, and
/// `\\host\share` would reach the host over SMB before any check.
const WINDOWS_NAMES: [&str; 7] = [
    r"\\host\share\f",
    r"\\?\UNC\host\share\f",
    r"\\?\C$\x",
    r"\\.\pipe\p",
    r"\x",
    r"\\host/share/f",
    r"//host/share/f",
];

#[test]
fn a_name_with_a_prefix_or_a_root_is_refused_before_any_file_system_call() {
    use std::path::Path;
    for name in WINDOWS_NAMES {
        // Plain parts where `\` is no separator, a prefix or a root where it is.
        let plain = !cfg!(windows) && !name.starts_with('/');
        assert_eq!(super::plain(Path::new(name)), plain, "{name}");
    }
    for name in ["a.txt", "./sub/s.txt", "sub/./s.txt", "sub/"] {
        assert!(super::plain(Path::new(name)), "{name}");
    }
    for name in ["sub/../a.txt", "/a.txt"] {
        assert!(!super::plain(Path::new(name)), "{name}");
    }
    let (base, root) = folder("windows");
    for name in WINDOWS_NAMES
        .into_iter()
        .filter(|name| !name.starts_with('/'))
    {
        let line = format!("GET /{name} HTTP/1.0\r\n");
        assert_eq!(
            refused(&answer(Mode::Www, &root, line.as_bytes(), false)).as_deref(),
            Some(format!("Error opening '{name}' mode='r'\r\n").as_str()),
            "{name}"
        );
    }
    for (name, shown) in [(r"C:\x", "C"), ("C:x", "C"), (r"\\?\C:\x", r"\\?\C")] {
        let line = format!("GET /{name} HTTP/1.0\r\n");
        assert_eq!(
            refused(&answer(Mode::Www, &root, line.as_bytes(), false)).as_deref(),
            Some(format!("'{shown}' contains '..' or ':'\r\n").as_str()),
            "{name}"
        );
    }
    let _ = std::fs::remove_dir_all(base);
}

#[cfg(unix)]
#[test]
fn the_file_opened_is_checked_against_the_one_named() {
    let (base, _root) = folder("same");
    let folder = base.join("root");
    let meta = |name: &str| std::fs::metadata(folder.join(name)).expect("metadata");
    let file = |name: &str| std::fs::File::open(folder.join(name)).expect("opens");
    assert!(super::same_file(&meta("a.txt"), &file("a.txt")));
    assert!(!super::same_file(&meta("a.txt"), &file("b.html")));
    let _ = std::fs::remove_dir_all(base);
}

/// `answer` for `line`, which must come within 20 seconds: an open that
/// blocks fails the test rather than hanging it.
#[cfg(unix)]
fn answer_in_time(root: Root, line: &'static [u8]) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(refused(&answer(Mode::Www, &root, line, false)));
    });
    rx.recv_timeout(std::time::Duration::from_secs(20))
        .expect("answers without blocking")
}

#[cfg(unix)]
fn mkfifo(path: &std::path::Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("runs mkfifo");
    assert!(made.success(), "mkfifo {}", path.display());
}

#[cfg(unix)]
#[test]
fn a_fifo_inside_the_folder_or_behind_a_link_is_not_opened() {
    let (base, _) = folder("fifo");
    let folder = base.join("root");
    mkfifo(&folder.join("fifo"));
    mkfifo(&base.join("outside"));
    std::os::unix::fs::symlink("../outside", folder.join("linkfifo")).expect("links");
    for (line, text) in [
        (
            &b"GET /fifo HTTP/1.0\r\n"[..],
            "Error opening 'fifo' mode='r'\r\n",
        ),
        (
            b"GET /linkfifo HTTP/1.0\r\n",
            "Error opening 'linkfifo' mode='r'\r\n",
        ),
    ] {
        let root = Root::new(folder.clone()).expect("resolves");
        assert_eq!(answer_in_time(root, line).as_deref(), Some(text));
    }
    // A FIFO swapped in for a checked file opens without blocking, and is
    // then refused as another file than the one checked.
    let named = std::fs::metadata(folder.join("a.txt")).expect("metadata");
    let (tx, rx) = std::sync::mpsc::channel();
    let fifo = folder.join("fifo");
    std::thread::spawn(move || {
        let _ = tx.send(super::open(&fifo).map(|file| super::same_file(&named, &file)));
    });
    let opened = rx
        .recv_timeout(std::time::Duration::from_secs(20))
        .expect("opens without blocking");
    assert!(matches!(opened, Ok(false)), "{opened:?}");
    let _ = std::fs::remove_dir_all(base);
}
