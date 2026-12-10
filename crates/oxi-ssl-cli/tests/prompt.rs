//! The passphrase prompt on a terminal, which the recorded corpus cannot
//! reach: each test runs `oxi-ssl` on a pseudo-terminal it drives, types
//! at it, and reads what the terminal shows. Echo is off before the prompt
//! shows and while an answer is typed, Ctrl-C and Ctrl-Z cancel the
//! prompt, and the terminal gets back the settings it had before, however
//! the prompt ends, a signal that kills the command included, with no
//! process left holding the terminal. When `stty` cannot turn echo off,
//! nothing is read.
//!
//! Every wait has a deadline, after which the test kills the command and
//! fails, so a prompt that never ends cannot hang the test.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr,
};

mod common;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Settings {
    input: InputModes,
    local: LocalModes,
    eol: u8,
    eol2: u8,
    intr: u8,
}

impl Settings {
    fn of(terminal: &OwnedFd) -> Self {
        let termios = tcgetattr(terminal).unwrap_or_else(|err| panic!("tcgetattr: {err}"));
        Self {
            input: termios.input_modes,
            local: termios.local_modes,
            eol: termios.special_codes[SpecialCodeIndex::VEOL],
            eol2: termios.special_codes[SpecialCodeIndex::VEOL2],
            intr: termios.special_codes[SpecialCodeIndex::VINTR],
        }
    }
}

/// `oxi-ssl` running on a pseudo-terminal, in a process group of its own:
/// its standard input, output, and error are the terminal, whose screen is
/// collected as it is written.
struct Session {
    master: File,
    terminal: OwnedFd,
    /// The terminal's path, `/dev/pts/N`.
    name: PathBuf,
    /// The terminal's settings before the command started, which it may
    /// change at once.
    before: Settings,
    screen: Arc<Mutex<Vec<u8>>>,
    child: Child,
}

impl Session {
    /// Runs `oxi-ssl` with `args` in `dir` on a new terminal, with echo
    /// off from the start unless `echo`, and with `PATH` set to `path`
    /// when given.
    fn start(dir: &Path, args: &[&str], echo: bool, path: Option<&Path>) -> Self {
        Self::spawn(dir, env!("CARGO_BIN_EXE_oxi-ssl"), args, echo, path)
    }

    /// Runs `program` as [`Session::start`] runs `oxi-ssl`.
    fn spawn(dir: &Path, program: &str, args: &[&str], echo: bool, path: Option<&Path>) -> Self {
        // Both ends close on exec, so that a command another test starts
        // meanwhile does not hold this terminal.
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
            .unwrap_or_else(|err| panic!("openpt: {err}"));
        grantpt(&master).unwrap_or_else(|err| panic!("grantpt: {err}"));
        unlockpt(&master).unwrap_or_else(|err| panic!("unlockpt: {err}"));
        let name = ptsname(&master, Vec::new()).unwrap_or_else(|err| panic!("ptsname: {err}"));
        let terminal = rustix::fs::open(
            name.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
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
        let before = Settings::of(&terminal);
        // A shell that starts a job in the background, as a script's `&`
        // does, has it ignore SIGINT and SIGQUIT, and an ignored signal
        // stays ignored across exec; `env` puts every signal back to its
        // default first.
        let mut command = Command::new("/usr/bin/env");
        command
            .current_dir(dir)
            .arg("--default-signal")
            .arg(program)
            .args(args)
            .stdin(stdio())
            .stdout(stdio())
            .stderr(stdio())
            .process_group(0);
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
            name: PathBuf::from(name.to_string_lossy().into_owned()),
            before,
            screen,
            child,
        }
    }

    /// The other processes that hold the terminal open. A copy of this
    /// test between the fork and the exec of a command another test starts
    /// holds every descriptor for a moment, so copies of it are left out.
    fn holders(&self) -> Vec<String> {
        let me = std::process::id().to_string();
        let test = fs::read_link("/proc/self/exe").ok();
        let mut holders = Vec::new();
        for process in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = process.file_name().to_string_lossy().into_owned();
            if pid == me
                || !pid.bytes().all(|byte| byte.is_ascii_digit())
                || fs::read_link(process.path().join("exe")).ok() == test
            {
                continue;
            }
            let fds = fs::read_dir(process.path().join("fd"))
                .into_iter()
                .flatten();
            if fds
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|target| target == self.name))
            {
                let command = fs::read(process.path().join("cmdline")).unwrap_or_default();
                holders.push(format!("{pid} {}", String::from_utf8_lossy(&command)));
            }
        }
        holders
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
        self.wait_for_text(prompt);
        self.wait("echo off", |session| {
            !Settings::of(&session.terminal)
                .local
                .contains(LocalModes::ECHO)
        });
    }

    /// Waits for `text` on the screen.
    fn wait_for_text(&self, text: &str) {
        self.wait(text, |session| {
            session
                .screen()
                .windows(text.len())
                .any(|window| window == text.as_bytes())
        });
    }

    fn type_keys(&mut self, keys: &[u8]) {
        self.master
            .write_all(keys)
            .unwrap_or_else(|err| panic!("typing: {err}"));
    }

    /// Sends `signal` to the command's process group, or to the command
    /// alone when `group` is false.
    fn signal(&self, signal: &str, group: bool) {
        let pid = self.child.id();
        let target = if group {
            format!("-{pid}")
        } else {
            pid.to_string()
        };
        let kill = Command::new("kill")
            .args(["-s", signal, "--", &target])
            .spawn()
            .unwrap_or_else(|err| panic!("kill: {err}"));
        let status = common::finish(kill, "kill").status;
        assert!(status.success(), "kill -s {signal} {target}: {status}");
    }

    /// Waits for the command to end, then returns its exit code, what the
    /// terminal showed, and the terminal's settings, and checks that no
    /// other process holds the terminal.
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
        let holders = self.holders();
        assert!(holders.is_empty(), "left holding the terminal: {holders:?}");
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
    let before = session.before;
    assert!(before.local.contains(LocalModes::ECHO | LocalModes::ISIG));
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    let during = Settings::of(&session.terminal);
    assert!(!during.local.contains(LocalModes::ISIG), "{during:?}");
    assert_eq!(during.eol, 0x03, "Ctrl-C ends a line");
    assert_eq!(during.eol2, 0x1a, "Ctrl-Z ends a line");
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
    let before = session.before;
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
    let before = session.before;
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

/// `pkcs8` and `pkcs12` ask for their passwords themselves: Ctrl-C at the
/// prompt gives only their own line, as the oracles' do, whose error
/// stacks do not say the prompt was cancelled.
#[test]
fn ctrl_c_at_a_password_prompt_gives_the_commands_own_line() {
    let dir = folder("cancel-password");
    for (args, prompt, line) in [
        (
            &["pkcs8", "-in", "ED25519.enc.pem"][..],
            "Enter Password:",
            Some("Can't read Password"),
        ),
        (
            &["pkcs8", "-topk8", "-in", "ED25519.pem"][..],
            "Enter Encryption Password:",
            None,
        ),
    ] {
        let mut session = Session::start(&dir, args, true, None);
        let before = session.before;
        session.wait_for_prompt(prompt);
        session.type_keys(b"sec\x03");
        let (code, screen, after) = session.finish();
        assert_eq!(code, Some(1), "{screen}");
        assert!(!screen.contains("interrupted or cancelled"), "{screen}");
        let after_prompt = screen.split(prompt).nth(1).unwrap_or_default().trim();
        assert_eq!(after_prompt, line.unwrap_or_default(), "{screen}");
        assert_eq!(after, before);
    }
}

/// Ctrl-Z cancels the prompt too, as the oracle's does, rather than
/// suspend the command with echo off.
#[test]
fn ctrl_z_cancels_the_prompt() {
    let dir = folder("suspend");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = session.before;
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    session.type_keys(b"sec\x1a");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(1), "{screen}");
    assert!(screen.contains("interrupted or cancelled"), "{screen}");
    assert_eq!(after, before);
}

/// An answer typed the moment the prompt shows is not shown: echo is off
/// before the prompt is written.
#[test]
fn an_answer_typed_at_once_is_not_shown() {
    let dir = folder("race");
    for _ in 0..10 {
        let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
        session.wait_for_text("Enter pass phrase for ED25519.enc.pem:");
        session.type_keys(b"secret\n");
        let (code, screen, _) = session.finish();
        assert_eq!(code, Some(0), "{screen}");
        assert!(!screen.contains("secret"), "the answer was shown: {screen}");
    }
}

/// A command killed by `signal` at the prompt, sent to its process group
/// or to it alone, leaves the terminal with the settings it had before,
/// and nothing holding it.
fn killed_at_the_prompt(test: &str, signal: &str, group: bool) {
    let dir = folder(test);
    let session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = session.before;
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    session.signal(signal, group);
    let mut child = session;
    let start = Instant::now();
    while child.child.try_wait().ok().flatten().is_none() {
        assert!(
            start.elapsed() < DEADLINE,
            "SIG{signal} did not end the command"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait(
        "the settings back and nothing holding the terminal",
        |session| Settings::of(&session.terminal) == before && session.holders().is_empty(),
    );
}

#[test]
fn sigterm_brings_the_settings_back() {
    killed_at_the_prompt("term", "TERM", true);
}

#[test]
fn sighup_brings_the_settings_back() {
    killed_at_the_prompt("hup", "HUP", true);
}

#[test]
fn sigint_brings_the_settings_back() {
    killed_at_the_prompt("int", "INT", true);
}

#[test]
fn sigquit_brings_the_settings_back() {
    killed_at_the_prompt("quit", "QUIT", true);
}

/// SIGKILL, sent to the command alone, as the kernel's out-of-memory
/// killer sends it.
#[test]
fn sigkill_brings_the_settings_back() {
    killed_at_the_prompt("kill", "KILL", false);
}

/// Under a shell with job control, which takes the terminal back the moment
/// the command dies, the guard still puts the settings back, though its
/// process group is no longer the terminal's foreground.
#[test]
fn the_settings_come_back_under_job_control() {
    let dir = folder("job-control");
    let program = env!("CARGO_BIN_EXE_oxi-ssl");
    let script = r#"set -m; "$0" "$@"; read -r x"#;
    let args = [
        "-w",
        "-c",
        "sh",
        "-c",
        script,
        program,
        "pkey",
        "-in",
        "ED25519.enc.pem",
    ];
    let mut session = Session::spawn(&dir, "setsid", &args, true, None);
    let before = session.before;
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    let holders = session.holders();
    let started = format!("{program}\0pkey\0");
    let command = holders
        .iter()
        .find_map(|holder| {
            let (pid, command) = holder.split_once(' ')?;
            command.starts_with(&started).then_some(pid)
        })
        .unwrap_or_else(|| panic!("no command among {holders:?}"));
    let kill = Command::new("kill")
        .args(["-s", "TERM", command])
        .spawn()
        .unwrap_or_else(|err| panic!("kill: {err}"));
    let status = common::finish(kill, "kill").status;
    assert!(status.success(), "kill -s TERM {command}: {status}");
    session.wait("the settings back", |session| {
        Settings::of(&session.terminal) == before
    });
    session.type_keys(b"\n");
    let (code, screen, _) = session.finish();
    assert_eq!(code, Some(0), "{screen}");
}

/// With its guard killed, the command puts the settings back itself.
#[test]
fn the_settings_come_back_without_the_guard() {
    let dir = folder("no-guard");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = session.before;
    session.wait_for_prompt("Enter pass phrase for ED25519.enc.pem:");
    let pid = session.child.id();
    let children = fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_else(|err| panic!("children of {pid}: {err}"));
    let guard = children
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("no guard"));
    let kill = Command::new("kill")
        .args(["-s", "KILL", guard])
        .spawn()
        .unwrap_or_else(|err| panic!("kill: {err}"));
    let status = common::finish(kill, "kill").status;
    assert!(status.success(), "kill -s KILL {guard}: {status}");
    session.type_keys(b"secret\n");
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(0), "{screen}");
    assert_eq!(after, before);
}

/// End of input at the prompt fails the command and brings the settings
/// back.
#[test]
fn end_of_input_brings_the_settings_back() {
    let dir = folder("eof");
    let mut session = Session::start(&dir, &["pkey", "-in", "ED25519.enc.pem"], true, None);
    let before = session.before;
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
    let before = session.before;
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
    let before = session.before;
    let (code, screen, after) = session.finish();
    assert_eq!(code, Some(1), "{screen}");
    assert!(
        screen.contains("Can't turn off echo to read the pass phrase; give it with -passin"),
        "{screen}"
    );
    assert_eq!(after, before);
}
