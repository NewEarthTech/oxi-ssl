//! The passphrase prompt on a terminal, which the recorded corpus cannot
//! reach: each test runs `oxi-ssl` on a pseudo-terminal it drives, types
//! at it, and reads what the terminal shows. Echo stays off while an
//! answer is typed, Ctrl-C cancels the prompt, and the terminal gets back
//! the settings it had before, however the prompt ends. When `stty` cannot
//! turn echo off, nothing is read.
//!
//! Every wait has a deadline, after which the test kills the command and
//! fails, so a prompt that never ends cannot hang the test.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr,
};

/// How long any one step may take.
const DEADLINE: Duration = Duration::from_secs(20);

/// A fresh folder for `test` holding the corpus's ED25519 key, plain and
/// encrypted under `secret`.
fn folder(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("prompt-{test}"));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust/app-cases/files/keys");
    for name in ["ED25519.pem", "ED25519.enc.pem"] {
        fs::copy(keys.join(name), dir.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    dir
}

/// The terminal settings a prompt changes, to compare before and after.
#[derive(Debug, PartialEq, Eq)]
struct Settings {
    input: InputModes,
    local: LocalModes,
    eol: u8,
    intr: u8,
}

impl Settings {
    fn of(terminal: &OwnedFd) -> Self {
        let termios = tcgetattr(terminal).unwrap_or_else(|err| panic!("tcgetattr: {err}"));
        Self {
            input: termios.input_modes,
            local: termios.local_modes,
            eol: termios.special_codes[SpecialCodeIndex::VEOL],
            intr: termios.special_codes[SpecialCodeIndex::VINTR],
        }
    }
}

/// `oxi-ssl` running on a pseudo-terminal: its standard input, output, and
/// error are the terminal, whose screen is collected as it is written.
struct Session {
    master: File,
    terminal: OwnedFd,
    screen: Arc<Mutex<Vec<u8>>>,
    child: Child,
}

impl Session {
    /// Runs `oxi-ssl` with `args` in `dir` on a new terminal, with echo
    /// off from the start unless `echo`, and with `PATH` set to `path`
    /// when given.
    fn start(dir: &Path, args: &[&str], echo: bool, path: Option<&Path>) -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)
            .unwrap_or_else(|err| panic!("openpt: {err}"));
        grantpt(&master).unwrap_or_else(|err| panic!("grantpt: {err}"));
        unlockpt(&master).unwrap_or_else(|err| panic!("unlockpt: {err}"));
        let name = ptsname(&master, Vec::new()).unwrap_or_else(|err| panic!("ptsname: {err}"));
        let terminal = rustix::fs::open(
            name.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .unwrap_or_else(|err| panic!("{name:?}: {err}"));
        if !echo {
            let mut termios = tcgetattr(&terminal).unwrap_or_else(|err| panic!("{err}"));
            termios.local_modes.remove(LocalModes::ECHO);
            tcsetattr(&terminal, OptionalActions::Now, &termios)
                .unwrap_or_else(|err| panic!("tcsetattr: {err}"));
        }
        let stdio = || {
            Stdio::from(
                terminal
                    .try_clone()
                    .unwrap_or_else(|err| panic!("dup: {err}")),
            )
        };
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-ssl"));
        command
            .current_dir(dir)
            .args(args)
            .stdin(stdio())
            .stdout(stdio())
            .stderr(stdio());
        if let Some(path) = path {
            command.env("PATH", path);
        }
        let child = command
            .spawn()
            .unwrap_or_else(|err| panic!("{args:?}: {err}"));
        drop(command);
        let master = File::from(master);
        let screen = Arc::new(Mutex::new(Vec::new()));
        let mut reader = master
            .try_clone()
            .unwrap_or_else(|err| panic!("dup: {err}"));
        let shown = Arc::clone(&screen);
        // The reader ends when the last copy of the terminal closes.
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = reader.read(&mut buffer) {
                shown
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(&buffer[..read]);
            }
        });
        Self {
            master,
            terminal,
            screen,
            child,
        }
    }

    fn screen(&self) -> Vec<u8> {
        self.screen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Waits until `done` holds, or fails the test after the deadline.
    fn wait(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let start = Instant::now();
        while !done(self) {
            assert!(
                start.elapsed() < DEADLINE,
                "no {what}; the terminal shows {:?}",
                String::from_utf8_lossy(&self.screen())
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Waits for `prompt` on the screen, then for echo to go off.
    fn wait_for_prompt(&self, prompt: &str) {
        self.wait(prompt, |session| {
            session
                .screen()
                .windows(prompt.len())
                .any(|window| window == prompt.as_bytes())
        });
        self.wait("echo off", |session| {
            !Settings::of(&session.terminal)
                .local
                .contains(LocalModes::ECHO)
        });
    }

    fn type_keys(&mut self, keys: &[u8]) {
        self.master
            .write_all(keys)
            .unwrap_or_else(|err| panic!("typing: {err}"));
    }

    /// Waits for the command to end, then returns its exit code, what the
    /// terminal showed, and the terminal's settings.
    fn finish(mut self) -> (Option<i32>, String, Settings) {
        let start = Instant::now();
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < DEADLINE => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    panic!(
                        "the command did not end; the terminal shows {:?}",
                        String::from_utf8_lossy(&self.screen())
                    );
                }
            }
        };
        let settings = Settings::of(&self.terminal);
        // What the command wrote last is on the screen once the reader has
        // drained the terminal; give it a moment.
        std::thread::sleep(Duration::from_millis(50));
        let screen = String::from_utf8_lossy(&self.screen()).into_owned();
        (status.code(), screen, settings)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// While the answer is typed, echo and signals are off and Ctrl-C ends a
/// line; the answer is not shown, and the settings come back after.
#[test]
fn an_answer_is_typed_unseen_and_the_settings_come_back() {
    let dir = folder("typed");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = Settings::of(&session.terminal);
    assert!(before.local.contains(LocalModes::ECHO | LocalModes::ISIG));
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    let during = Settings::of(&session.terminal);
    assert!(!during.local.contains(LocalModes::ISIG), "{during:?}");
    assert_eq!(during.eol, 0x03, "Ctrl-C ends a line");
    session.type_keys(b"secret\n");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(0), "{screen}");
    assert!(screen.contains("BEGIN PRIVATE KEY"), "{screen}");
    assert!(!screen.contains("secret"), "the answer was shown: {screen}");
    assert_eq!(after, before);
}

/// Both answers of a new key's passphrase are typed unseen.
#[test]
fn both_answers_for_a_new_key_are_typed_unseen() {
    let dir = folder("twice");
    let args = ["pkey", "-in", "ED25519.pem", "-aes128", "-out", "key.pem"];
    let mut session = Session::start(&dir, &args, true, None);
    let before = Settings::of(&session.terminal);
    session.wait_for_prompt("Enter pass phrase:");
    session.type_keys(b"hidden\n");
    session.wait_for_prompt("Verifying - Enter pass phrase:");
    session.type_keys(b"hidden\n");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(0), "{screen}");
    assert!(!screen.contains("hidden"), "an answer was shown: {screen}");
    assert_eq!(after, before);
    let written = fs::read_to_string(dir.join("key.pem")).unwrap_or_default();
    assert!(written.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
}

/// Ctrl-C cancels the prompt: the command says so and fails as for a
/// missing answer, and the settings come back.
#[test]
fn ctrl_c_cancels_the_prompt() {
    let dir = folder("cancel");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = Settings::of(&session.terminal);
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    session.type_keys(b"sec\x03");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(1), "{screen}");
    assert!(screen.contains("interrupted or cancelled"), "{screen}");
    assert!(
        screen.contains("Could not find or decode private key of key from ED25519.enc.pem"),
        "{screen}"
    );
    assert!(!screen.contains("sec\r"), "the answer was shown: {screen}");
    assert_eq!(after, before);
}

/// End of input at the prompt fails the command and brings the settings
/// back.
#[test]
fn end_of_input_brings_the_settings_back() {
    let dir = folder("eof");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = Settings::of(&session.terminal);
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    session.type_keys(b"\x04");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(1), "{screen}");
    assert_eq!(after, before);
}

/// A terminal whose echo was off before the prompt keeps it off after:
/// the prompt puts back the settings it found rather than turning echo on.
#[test]
fn echo_that_was_off_stays_off() {
    let dir = folder("echo-off");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], false, None);
    let before = Settings::of(&session.terminal);
    assert!(!before.local.contains(LocalModes::ECHO));
    session.wait("the prompt", |session| {
        String::from_utf8_lossy(&session.screen()).contains("Enter pass phrase")
    });
    session.wait("signals off", |session| {
        !Settings::of(&session.terminal)
            .local
            .contains(LocalModes::ISIG)
    });
    session.type_keys(b"secret\n");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(0), "{screen}");
    assert_eq!(after, before);
}

/// Without `stty`, echo cannot be turned off, so the prompt reads nothing
/// and says to give the passphrase with `-passin`.
#[test]
fn without_stty_nothing_is_read() {
    let dir = folder("no-stty");
    let empty = dir.join("empty");
    fs::create_dir_all(&empty).unwrap_or_else(|err| panic!("{}: {err}", empty.display()));
    let session = Session::start(
        &dir,
        &["pkey", "-in", "ED25519.enc.pem"],
        true,
        Some(&empty),
    );
    let before = Settings::of(&session.terminal);
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(1), "{screen}");
    assert!(
        screen.contains("Can't turn off echo to read the pass phrase; give it with -passin"),
        "{screen}"
    );
    assert_eq!(after, before);
}
