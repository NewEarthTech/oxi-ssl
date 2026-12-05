//! Runs batches of inputs in fresh children, with a deadline, a memory
//! cap, and coverage read from each child's raw profile.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::child::{Failure, Line, frame};
use crate::profile::{self, Layout};
use crate::seeds;
use crate::targets::Target;

/// How often the parent checks a running child's memory.
const POLL: Duration = Duration::from_millis(20);

/// How a batch ended.
#[derive(Debug)]
pub enum End {
    /// The child ran every input and exited; the counters it hit, or none
    /// when coverage is off.
    Clean(Vec<u64>),
    /// The child ended before its last input: `kind` names how, such as
    /// `abort` or `timeout`, and `detail` is what it printed.
    Died {
        /// How the child ended.
        kind: String,
        /// The tail of its stderr, or why the parent killed it.
        detail: String,
    },
}

/// What a child made of a batch.
#[derive(Debug)]
pub struct Batch {
    /// Each input that failed a check, by its index in the batch.
    pub failures: Vec<(usize, Failure)>,
    /// How many inputs the child reported finished. When it died, the
    /// input that killed it is among the next
    /// [`FLUSH_EVERY`](crate::child::FLUSH_EVERY).
    pub finished: usize,
    /// How the child ended.
    pub end: End,
    /// How long the batch took.
    pub elapsed: Duration,
}

/// Why the parent killed a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kill {
    Timeout,
    Memory,
}

/// Spawns children of one target and runs batches in them.
pub struct Runner {
    exe: PathBuf,
    target: String,
    work: PathBuf,
    sandbox: PathBuf,
    coverage: Option<Layout>,
    timeout: Duration,
    memory: u64,
    prlimit: bool,
    /// Inputs run so far, in every child.
    pub execs: u64,
    /// Children spawned so far.
    pub spawns: u64,
}

impl Runner {
    /// A runner of `target` in children of `exe`, keeping its scratch files
    /// in `work`. `coverage` is the binary's profile layout, or `None` to
    /// run without reading coverage. Each input gets `timeout` to finish,
    /// and each child `memory` bytes.
    ///
    /// Children run in `work/sandbox`, a read-only directory that holds
    /// `files`: pairs of a directory under `root` and a pattern of the
    /// files in it to copy, which keep their directory's last component.
    /// A target that opens files by relative path finds only those, and
    /// can write nothing.
    ///
    /// # Errors
    ///
    /// When `work` or the sandbox cannot be made.
    pub fn new(
        exe: PathBuf,
        target: &Target,
        work: PathBuf,
        root: &Path,
        coverage: Option<Layout>,
        timeout: Duration,
        memory: u64,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(&work)?;
        let work = work.canonicalize()?;
        let sandbox = work.join("sandbox");
        make_sandbox(&sandbox, root, target.files)?;
        let prlimit = cfg!(target_os = "linux")
            && Command::new("prlimit")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success());
        Ok(Self {
            exe,
            target: target.name.into(),
            work,
            sandbox,
            coverage,
            timeout,
            memory,
            prlimit,
            execs: 0,
            spawns: 0,
        })
    }

    /// How long one input may run.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Changes how long one input may run.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Whether children run under an address-space limit.
    pub fn limits_address_space(&self) -> bool {
        self.prlimit
    }

    fn profile_path(&self) -> PathBuf {
        self.work.join("child.profraw")
    }

    fn spawn(&mut self) -> std::io::Result<Child> {
        let profile = self.profile_path();
        match std::fs::remove_file(&profile) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let stderr = File::create(self.work.join("child.stderr"))?;
        let mut command = if self.prlimit {
            let mut command = Command::new("prlimit");
            command
                .arg(format!("--as={}", self.memory))
                .arg("--")
                .arg(&self.exe);
            command
        } else {
            Command::new(&self.exe)
        };
        command
            .arg("child")
            .arg(&self.target)
            .env("LLVM_PROFILE_FILE", &profile)
            .current_dir(&self.sandbox)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr));
        self.spawns += 1;
        command.spawn()
    }

    /// Runs `inputs` in one fresh child.
    ///
    /// # Errors
    ///
    /// When the child cannot be spawned, or exits cleanly without a
    /// readable profile.
    pub fn run(&mut self, inputs: &[Vec<u8>]) -> Result<Batch, String> {
        let started = Instant::now();
        let mut child = self
            .spawn()
            .map_err(|error| format!("cannot spawn a child: {error}"))?;
        let mut framed = Vec::with_capacity(inputs.iter().map(|input| input.len() + 4).sum());
        for input in inputs {
            frame(&mut framed, input);
        }
        let stdin = child.stdin.take();
        let writer = thread::spawn(move || {
            if let Some(mut stdin) = stdin {
                let _ = stdin.write_all(&framed);
            }
        });
        let (lines, received) = mpsc::channel();
        let stdout = child.stdout.take();
        let reader = thread::spawn(move || {
            let Some(stdout) = stdout else { return };
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        let mut failures = Vec::new();
        let mut finished = 0;
        let mut done = false;
        let mut killed = None;
        let mut progress = Instant::now();
        loop {
            match received.recv_timeout(POLL) {
                Ok(line) => match Line::parse(&line) {
                    Some(Line::Failed(index, failure)) => failures.push((index, failure)),
                    Some(Line::Progress(count)) => {
                        finished = count;
                        progress = Instant::now();
                    }
                    Some(Line::Done(count)) => {
                        finished = count;
                        done = true;
                    }
                    None => {}
                },
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if progress.elapsed() > self.timeout {
                killed = Some(Kill::Timeout);
            } else if resident_bytes(child.id()).is_some_and(|bytes| bytes > self.memory) {
                killed = Some(Kill::Memory);
            }
            if killed.is_some() {
                let _ = child.kill();
                break;
            }
        }
        let exit = child
            .wait()
            .map_err(|error| format!("cannot wait for a child: {error}"))?;
        let _ = writer.join();
        let _ = reader.join();
        self.execs += finished as u64;
        let end = if done && finished == inputs.len() && exit.success() && killed.is_none() {
            End::Clean(self.counters()?)
        } else {
            let (kind, detail) = self.classify(exit, killed);
            End::Died { kind, detail }
        };
        Ok(Batch {
            failures,
            finished,
            end,
            elapsed: started.elapsed(),
        })
    }

    fn counters(&self) -> Result<Vec<u64>, String> {
        let Some(layout) = self.coverage else {
            return Ok(Vec::new());
        };
        profile::read_counters(&self.profile_path(), layout).map_err(|error| error.to_string())
    }

    /// Names how a child ended from its exit status, its stderr, and
    /// whether the parent killed it.
    fn classify(&self, exit: ExitStatus, killed: Option<Kill>) -> (String, String) {
        let stderr = tail(&self.work.join("child.stderr"));
        let kind = match killed {
            Some(Kill::Timeout) => {
                return (
                    "timeout".into(),
                    format!("no status for {} ms", self.timeout.as_millis()),
                );
            }
            Some(Kill::Memory) => {
                return (
                    "out-of-memory".into(),
                    format!("resident memory passed {} MiB", self.memory >> 20),
                );
            }
            None if stderr.contains("has overflowed its stack") => "stack-overflow".to_string(),
            None if stderr.contains("memory allocation of") => "alloc-failure".to_string(),
            None => match signal(exit) {
                Some(6) => "abort".to_string(),
                Some(number) => format!("signal-{number}"),
                None => format!("exit-{}", exit.code().unwrap_or(-1)),
            },
        };
        (kind, stderr)
    }
}

#[cfg(unix)]
fn signal(exit: ExitStatus) -> Option<i32> {
    std::os::unix::process::ExitStatusExt::signal(&exit)
}

#[cfg(not(unix))]
fn signal(_exit: ExitStatus) -> Option<i32> {
    None
}

/// The resident set of process `pid` in bytes, from `/proc`. `None` where
/// there is no `/proc` or the process is gone.
fn resident_bytes(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// The last few lines of a child's stderr, on one line.
fn tail(path: &Path) -> String {
    let text = std::fs::read(path).unwrap_or_default();
    let start = text.len().saturating_sub(2048);
    let text = String::from_utf8_lossy(&text[start..]);
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Builds the read-only directory children run in, from scratch.
fn make_sandbox(sandbox: &Path, root: &Path, files: &[(&str, &str)]) -> std::io::Result<()> {
    if sandbox.exists() {
        set_writable(sandbox)?;
        std::fs::remove_dir_all(sandbox)?;
    }
    std::fs::create_dir_all(sandbox)?;
    for (dir, pattern) in files {
        let source = root.join(dir);
        let name = source.file_name().unwrap_or_default();
        let into = sandbox.join(name);
        std::fs::create_dir_all(&into)?;
        for file in seeds::glob(&source, pattern) {
            std::fs::copy(&file, into.join(file.file_name().unwrap_or_default()))?;
        }
    }
    set_read_only(sandbox)
}

fn set_read_only(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            set_read_only(&entry?.path())?;
        }
    }
    let mut permissions = std::fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(path, permissions)
}

fn set_writable(path: &Path) -> std::io::Result<()> {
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
