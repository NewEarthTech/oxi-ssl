//! `scripts/test-waits.py`, the check that finds a test waiting on a
//! child, a socket, or a channel with no deadline, run over planted test
//! files: each wait it must report, and the same wait with its deadline,
//! which it must not.
//!
//! The check is a Python script, so the test skips, and says so, where no
//! `python3` runs.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use oxi_ssl_conformance::CommandDeadline;

/// Planted files: a name, its text, and the lines the check reports, as
/// `LINE: REASON`.
const PLANTED: &[(&str, &str, &[&str])] = &[
    (
        "child.rs",
        r#"fn run() {
    let out = Command::new("x")
        .arg("y")
        .output()
        .expect("runs");
    let status = Command::new("x").status().expect("runs");
    let mut child = Command::new("x").spawn().expect("runs");
    let _ = child.wait();
    let _ = child.wait_with_output();
    let status = response.status();
    let out = Command::new("x").output_in_time().expect("runs");
    let _ = child.kill();
    let _ = child.wait();
}
"#,
        &[
            "4: waits on a child with no deadline",
            "6: waits on a child with no deadline",
            "8: waits on a child with no deadline",
            "9: waits on a child with no deadline",
        ],
    ),
    (
        "wrapper.rs",
        r#"impl Process {
    fn wait(&mut self) {
        while started.elapsed() < LIMIT {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
        }
    }
}
fn run(mut server: Process) {
    server.wait();
    let _ = server.child.wait();
}
"#,
        &["12: waits on a child with no deadline"],
    ),
    (
        "quoted.rs",
        r##"fn run() {
    // let _ = child.wait();
    let text = "child.wait() and listener.accept()";
    let raw = r#"lines.recv()"#;
    let quote = '"';
    let _ = child.wait();
}
"##,
        &["6: waits on a child with no deadline"],
    ),
    (
        "channel.rs",
        r#"fn run(lines: Receiver<String>) {
    let line = lines.recv();
    let line = lines.recv_timeout(LIMIT);
}
"#,
        &["2: waits on a channel with no deadline"],
    ),
    (
        "accept.rs",
        r#"fn blocking(listener: TcpListener) {
    let (stream, _) = listener.accept().expect("accepts");
}
fn polled(listener: TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking");
    let (stream, _) = listener.accept().expect("accepts");
}
fn queued(listener: TcpListener, address: SocketAddr) {
    let client = TcpStream::connect(address).expect("connects");
    let (server, _) = listener.accept().expect("accepts");
}
fn each(listener: TcpListener) {
    for stream in listener.incoming() {}
}
"#,
        &[
            "2: waits for a connection with no deadline",
            "13: waits for a connection with no deadline",
        ],
    ),
    (
        "read.rs",
        r#"fn unbounded(port: u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    stream.read_to_end(&mut bytes).expect("reads");
}
fn bounded(port: u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connects");
    stream.set_read_timeout(Some(LIMIT)).expect("timeout");
    stream.read_to_end(&mut bytes).expect("reads");
}
fn buffered(listener: TcpListener) {
    listener.set_nonblocking(true).expect("nonblocking");
    let Ok((tcp, _)) = listener.accept() else {
        return;
    };
    let lines = BufReader::new(&tcp).lines();
}
fn unread(port: u16) {
    drop(TcpStream::connect(("127.0.0.1", port)));
    let stream = UnixStream::connect(path).expect("connects");
    handshake(stream);
}
"#,
        &[
            "2: reads a socket with no deadline",
            "12: reads a socket with no deadline",
        ],
    ),
];

/// The repository's root, which holds the script.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

#[test]
fn the_check_reports_each_planted_wait_and_no_bounded_one() {
    let python = Command::new("python3").arg("--version").output_in_time();
    if !python.is_ok_and(|out| out.status.success()) {
        eprintln!("SKIP test-waits: no python3");
        return;
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("test-waits")
        .join("tests");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let mut expected = Vec::new();
    let mut paths = Vec::new();
    for (name, text, reports) in PLANTED {
        let path = dir.join(name);
        fs::write(&path, text).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        expected.extend(reports.iter().map(|report| format!("{name}:{report}")));
        paths.push(path);
    }
    let out = Command::new("python3")
        .arg("-I")
        .arg(root().join("scripts").join("test-waits.py"))
        .args(&paths)
        .output_in_time()
        .unwrap_or_else(|err| panic!("python3: {err}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let found: Vec<String> = stdout
        .lines()
        .filter_map(|line| {
            let (path, rest) = line.split_once(".rs:")?;
            let name = Path::new(&format!("{path}.rs"))
                .file_name()?
                .to_str()?
                .to_string();
            let (number, rest) = rest.split_once(": ")?;
            let reason = rest.split(": ").next()?;
            Some(format!("{name}:{number}: {reason}"))
        })
        .collect();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(found, expected, "{stdout}");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn the_check_exits_0_on_a_file_with_no_wait() {
    let python = Command::new("python3").arg("--version").output_in_time();
    if !python.is_ok_and(|out| out.status.success()) {
        eprintln!("SKIP test-waits: no python3");
        return;
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("test-waits-none")
        .join("tests");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let path = dir.join("none.rs");
    fs::write(&path, "fn add(a: u8) -> u8 {\n    a + 1\n}\n")
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let out = Command::new("python3")
        .arg("-I")
        .arg(root().join("scripts").join("test-waits.py"))
        .arg(&path)
        .output_in_time()
        .unwrap_or_else(|err| panic!("python3: {err}"));
    let _ = fs::remove_dir_all(&dir);
    assert_eq!((out.status.code(), out.stdout.is_empty()), (Some(0), true));
}
