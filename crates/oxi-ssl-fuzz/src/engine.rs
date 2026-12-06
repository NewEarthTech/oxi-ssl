//! The parent: mutates the corpus, runs batches, keeps every input that
//! reaches new code, and saves every crash minimized.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::child::FLUSH_EVERY;
use crate::cpu;
use crate::der_tree::Tree;
use crate::dictionary;
use crate::mutate::{Format, Mutator};
use crate::profile::Layout;
use crate::rng::Rng;
use crate::runner::{Batch, End, Runner};
use crate::targets::Target;

/// The smallest batch, used after every batch that finds new coverage.
const MIN_BATCH: usize = 64;
/// The largest batch.
const MAX_BATCH: usize = 4096;
/// A batch grows only while it runs faster than this.
const GROW_BELOW: Duration = Duration::from_millis(500);
/// How long minimizing one crash may take.
const MINIMIZE_FOR: Duration = Duration::from_secs(60);

/// How a run is set up.
pub struct Options {
    /// The target.
    pub target: &'static Target,
    /// How much CPU time to fuzz for: the parent's and its children's
    /// together, as [`cpu::used`] counts it. The engine checks it between
    /// batches, when no child is running, and the batch that crosses it
    /// runs to the end, with any bisection or minimizing it starts, so a
    /// run spends a little more than this, all of it in
    /// [`Summary::cpu`].
    pub cpu_budget: Duration,
    /// The generator's seed.
    pub seed: u64,
    /// The repository root, which seed patterns are relative to.
    pub root: PathBuf,
    /// Where the working corpus and scratch files go.
    pub out: PathBuf,
    /// Where crash inputs go.
    pub crashes: PathBuf,
    /// How long one input may run.
    pub timeout: Duration,
    /// How much memory a child may use, in bytes.
    pub memory: u64,
    /// How often to print a progress line.
    pub log_every: Duration,
    /// A fixed batch size, in place of the adaptive one.
    pub batch: Option<usize>,
    /// Run without coverage feedback: mutate only the seeds, and keep no
    /// new input. Coverage is still counted, for comparison.
    pub blind: bool,
}

/// What a run found.
#[derive(Debug, Default)]
pub struct Summary {
    /// Inputs run.
    pub execs: u64,
    /// Children spawned.
    pub spawns: u64,
    /// CPU time the parent and its children used.
    pub cpu: Duration,
    /// Wall time the run took.
    pub wall: Duration,
    /// Inputs in the corpus at the end.
    pub corpus: usize,
    /// Counters hit at least once.
    pub covered: usize,
    /// Counters in the binary.
    pub counters: usize,
    /// Each distinct crash, by key, with its saved file and how often it
    /// recurred.
    pub crashes: BTreeMap<String, Crash>,
}

/// One distinct crash.
#[derive(Clone, Debug)]
pub struct Crash {
    /// `panic`, `mismatch`, `abort`, `stack-overflow`, `alloc-failure`,
    /// `out-of-memory`, `timeout`, or how else the child ended.
    pub kind: String,
    /// The panic site, or what the child printed.
    pub detail: String,
    /// The minimized input.
    pub path: PathBuf,
    /// When it was first seen, in wall time from the start of the run.
    pub found_after: Duration,
    /// Inputs run before it was first seen.
    pub found_at_exec: u64,
    /// How many inputs hit it.
    pub hits: u64,
}

/// A crash's bucket: its panic site, or how the child ended. Two inputs
/// with one key are one bug.
fn key(kind: &str, detail: &str) -> String {
    match kind {
        "panic" => format!("panic at {}", detail.split('\t').next().unwrap_or(detail)),
        "mismatch" => format!("mismatch in {}", detail.split(':').next().unwrap_or(detail)),
        other => other.to_string(),
    }
}

/// FNV-1a over `bytes`: a stable file name for an input or a crash key.
pub fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The parent's state over one run.
struct Engine<'a> {
    options: &'a Options,
    runner: Runner,
    mutator: Mutator,
    rng: Rng,
    corpus: Vec<Vec<u8>>,
    known: HashSet<u64>,
    seen: Vec<bool>,
    covered: usize,
    pending: Vec<Vec<u8>>,
    summary: Summary,
    started: Instant,
    cpu_started: Duration,
}

/// Fuzzes `options.target` for `options.cpu_budget` in children of this
/// binary, which must be built with `-C instrument-coverage`, and reports
/// what it found.
///
/// # Errors
///
/// When the binary is not built with coverage, a child cannot be spawned,
/// or a file cannot be written.
pub fn run(options: &Options) -> Result<Summary, String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let layout = Layout::of_binary(&exe).map_err(|error| error.to_string())?;
    run_with(options, exe, Some(layout))
}

/// Fuzzes in children of `exe`. With no `coverage` layout it reads no
/// profile, so the corpus never grows, but crashes are still caught.
///
/// # Errors
///
/// As for [`run`].
pub fn run_with(
    options: &Options,
    exe: PathBuf,
    coverage: Option<Layout>,
) -> Result<Summary, String> {
    let mut engine = Engine::new(options, exe, coverage)?;
    engine.load_seeds()?;
    engine.fuzz()?;
    let cpu = engine.cpu()?;
    let mut summary = engine.summary;
    summary.cpu = cpu;
    summary.wall = engine.started.elapsed();
    summary.execs = engine.runner.execs;
    summary.spawns = engine.runner.spawns;
    summary.corpus = engine.corpus.len();
    summary.covered = engine.covered;
    Ok(summary)
}

/// Runs `input` alone in a child of `exe` and, when it crashes, shrinks
/// it the way a run shrinks a new crash. Returns the crash's key and the
/// smaller input, or `None` when the input does not crash.
///
/// # Errors
///
/// When a child cannot be spawned.
pub fn minimize_input(
    options: &Options,
    exe: PathBuf,
    input: &[u8],
) -> Result<Option<(String, Vec<u8>)>, String> {
    let mut engine = Engine::new(options, exe, None)?;
    let batch = engine.runner.run(&[input.to_vec()])?;
    let found = match (batch.failures.first(), &batch.end) {
        (Some((_, failure)), _) => key(failure.kind(), &failure.detail()),
        (None, End::Died { kind, detail }) => key(kind, detail),
        (None, End::Clean(_)) => return Ok(None),
    };
    let smaller = engine.minimize(input, &found)?;
    Ok(Some((found, smaller)))
}

impl<'a> Engine<'a> {
    fn new(options: &'a Options, exe: PathBuf, coverage: Option<Layout>) -> Result<Self, String> {
        let target = options.target;
        let counters = coverage.map_or(0, |layout| usize::try_from(layout.counters).unwrap_or(0));
        let runner = Runner::new(
            exe,
            target,
            options
                .out
                .join("work")
                .join(std::process::id().to_string()),
            &options.root,
            coverage,
            options.timeout,
            options.memory,
        )
        .map_err(|error| error.to_string())?;
        if !runner.limits_address_space() {
            eprintln!("warning: prlimit not found; children run without an address-space limit");
        }
        Ok(Engine {
            options,
            runner,
            mutator: Mutator::new(
                target.format,
                dictionary::for_format(target.format),
                target.max_len,
            ),
            rng: Rng::new(options.seed),
            corpus: Vec::new(),
            known: HashSet::new(),
            seen: vec![false; counters],
            covered: 0,
            pending: Vec::new(),
            summary: Summary {
                counters,
                ..Summary::default()
            },
            started: Instant::now(),
            cpu_started: cpu::used()?,
        })
    }
}

impl Engine<'_> {
    fn corpus_dir(&self) -> PathBuf {
        self.options.out.join("corpus")
    }

    /// Runs every seed, keeps those that run cleanly, and records their
    /// coverage.
    fn load_seeds(&mut self) -> Result<(), String> {
        let mut seeds = Vec::new();
        for pattern in self.options.target.seeds {
            seeds.extend(crate::seeds::glob(&self.options.root, pattern));
        }
        seeds.extend(crate::seeds::glob(&self.corpus_dir(), "*"));
        let mut inputs: Vec<Vec<u8>> = seeds
            .iter()
            .filter_map(|path| std::fs::read(path).ok())
            .map(|mut input| {
                input.truncate(self.options.target.max_len);
                input
            })
            .filter(|input| self.known.insert(fnv(input)))
            .collect();
        let generated = (self.options.target.generate)();
        if !generated.is_empty() {
            let dir = self.corpus_dir();
            std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
            for input in generated {
                if self.known.insert(fnv(&input)) {
                    std::fs::write(dir.join(corpus_name(&input)), &input)
                        .map_err(|error| error.to_string())?;
                    inputs.push(input);
                }
            }
        }
        if inputs.is_empty() {
            inputs.push(Vec::new());
        }
        println!("seeds: {} inputs", inputs.len());
        while !inputs.is_empty() {
            let rest = inputs.split_off(inputs.len().min(256));
            let chunk = std::mem::replace(&mut inputs, rest);
            let batch = self.runner.run(&chunk)?;
            let requeue = self.absorb_crashes(&chunk, &batch)?;
            if let End::Clean(counters) = &batch.end {
                self.absorb(counters);
                let failed: HashSet<usize> =
                    batch.failures.iter().map(|(index, _)| *index).collect();
                self.corpus.extend(
                    chunk
                        .into_iter()
                        .enumerate()
                        .filter(|(index, _)| !failed.contains(index))
                        .map(|(_, input)| input),
                );
            }
            inputs.extend(requeue);
        }
        if self.corpus.is_empty() {
            self.corpus.push(Vec::new());
        }
        println!(
            "seeds: corpus {} counters {}/{}",
            self.corpus.len(),
            self.covered,
            self.seen.len()
        );
        Ok(())
    }

    /// Marks `counters` as seen and returns how many were new.
    fn absorb(&mut self, counters: &[u64]) -> usize {
        let mut new = 0;
        for (seen, &count) in self.seen.iter_mut().zip(counters) {
            if count != 0 && !*seen {
                *seen = true;
                new += 1;
            }
        }
        self.covered += new;
        new
    }

    fn has_new(&self, counters: &[u64]) -> bool {
        self.seen
            .iter()
            .zip(counters)
            .any(|(&seen, &count)| count != 0 && !seen)
    }

    fn generate(&mut self, count: usize) -> Vec<Vec<u8>> {
        let mut batch: Vec<Vec<u8>> = self
            .pending
            .drain(..self.pending.len().min(count))
            .collect();
        while batch.len() < count {
            let base = self.rng.below(self.corpus.len());
            let other = self.rng.below(self.corpus.len());
            let input = self
                .mutator
                .mutate(&mut self.rng, &self.corpus[base], &self.corpus[other]);
            batch.push(input);
        }
        batch
    }

    fn fuzz(&mut self) -> Result<(), String> {
        let mut size = self.options.batch.unwrap_or(MIN_BATCH);
        let mut next_log = self.options.log_every;
        while self.cpu()? < self.options.cpu_budget {
            let inputs = self.generate(size);
            let batch = self.runner.run(&inputs)?;
            let requeue = self.absorb_crashes(&inputs, &batch)?;
            self.pending.extend(requeue);
            let End::Clean(counters) = &batch.end else {
                continue;
            };
            if !self.options.blind && self.has_new(counters) {
                let failed: HashSet<usize> =
                    batch.failures.iter().map(|(index, _)| *index).collect();
                let clean: Vec<Vec<u8>> = inputs
                    .into_iter()
                    .enumerate()
                    .filter(|(index, _)| !failed.contains(index))
                    .map(|(_, input)| input)
                    .collect();
                self.bisect(clean)?;
                size = MIN_BATCH;
            } else if batch.elapsed < GROW_BELOW {
                size = (size * 2).min(MAX_BATCH);
            }
            // Counters no single input reaches alone, such as a cache's
            // second-use path, would otherwise look new in every batch.
            self.absorb(counters);
            if let Some(fixed) = self.options.batch {
                size = fixed;
            }
            if self.started.elapsed() >= next_log {
                self.log(size)?;
                next_log += self.options.log_every;
            }
        }
        self.log(size)
    }

    /// CPU time spent since the run started.
    fn cpu(&self) -> Result<Duration, String> {
        Ok(cpu::used()?.saturating_sub(self.cpu_started))
    }

    fn log(&self, size: usize) -> Result<(), String> {
        let elapsed = self.started.elapsed().as_secs_f64();
        println!(
            "t={:.0}s cpu={:.0}s execs={} exec/s={:.0} corpus={} counters={}/{} crashes={} batch={size}",
            elapsed,
            self.cpu()?.as_secs_f64(),
            self.runner.execs,
            self.runner.execs as f64 / elapsed.max(1e-9),
            self.corpus.len(),
            self.covered,
            self.seen.len(),
            self.summary.crashes.len(),
        );
        Ok(())
    }

    /// Splits `inputs`, which together reached new counters, until each
    /// input that reaches one on its own is found, and keeps those.
    fn bisect(&mut self, inputs: Vec<Vec<u8>>) -> Result<(), String> {
        let mut stack = vec![inputs];
        while let Some(inputs) = stack.pop() {
            if inputs.len() <= 1 {
                let batch = self.runner.run(&inputs)?;
                let requeue = self.absorb_crashes(&inputs, &batch)?;
                self.pending.extend(requeue);
                if let (End::Clean(counters), Some(input)) = (&batch.end, inputs.first()) {
                    self.keep(input, counters)?;
                }
                continue;
            }
            let mut halves = inputs;
            let right = halves.split_off(halves.len() / 2);
            for half in [right, halves] {
                let batch = self.runner.run(&half)?;
                let requeue = self.absorb_crashes(&half, &batch)?;
                self.pending.extend(requeue);
                match &batch.end {
                    End::Clean(counters) if half.len() == 1 => self.keep(&half[0], counters)?,
                    End::Clean(counters) if self.has_new(counters) => stack.push(half),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Adds `input` to the corpus if `counters` holds a counter no corpus
    /// input reached.
    fn keep(&mut self, input: &[u8], counters: &[u64]) -> Result<(), String> {
        if self.absorb(counters) == 0 || !self.known.insert(fnv(input)) {
            return Ok(());
        }
        self.corpus.push(input.to_vec());
        let dir = self.corpus_dir();
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        std::fs::write(dir.join(corpus_name(input)), input).map_err(|error| error.to_string())
    }

    /// Records every crash in a batch: the inputs that panicked or failed
    /// a round trip, and the input that killed the child, found by running
    /// each input after the last progress line alone. Returns the other
    /// inputs of a dead child's batch, whose coverage was lost with it, to
    /// run again.
    fn absorb_crashes(
        &mut self,
        inputs: &[Vec<u8>],
        batch: &Batch,
    ) -> Result<Vec<Vec<u8>>, String> {
        for (index, failure) in &batch.failures {
            if let Some(input) = inputs.get(*index) {
                self.crash(failure.kind(), &failure.detail(), input)?;
            }
        }
        let End::Died { kind, detail } = &batch.end else {
            return Ok(Vec::new());
        };
        let window = batch.finished..(batch.finished + FLUSH_EVERY).min(inputs.len());
        let mut culprit = None;
        for index in window.clone() {
            let alone = self.runner.run(std::slice::from_ref(&inputs[index]))?;
            if let End::Died { kind, detail } = alone.end {
                self.crash(&kind, &detail, &inputs[index])?;
                culprit = Some(index);
                break;
            }
        }
        if culprit.is_none() {
            println!(
                "note: a child died ({kind}: {detail}), and no input after its last progress line dies alone"
            );
        }
        let dropped = culprit.map_or(window, |index| index..index + 1);
        Ok(inputs[..dropped.start]
            .iter()
            .chain(&inputs[dropped.end..])
            .cloned()
            .collect())
    }

    fn crash(&mut self, kind: &str, detail: &str, input: &[u8]) -> Result<(), String> {
        let key = key(kind, detail);
        if let Some(crash) = self.summary.crashes.get_mut(&key) {
            crash.hits += 1;
            return Ok(());
        }
        let found_after = self.started.elapsed();
        let found_at_exec = self.runner.execs;
        let minimized = self.minimize(input, &key)?;
        let stem = format!("{kind}-{:08x}", fnv(key.as_bytes()) as u32);
        std::fs::create_dir_all(&self.options.crashes).map_err(|error| error.to_string())?;
        let path = self.options.crashes.join(&stem);
        std::fs::write(&path, &minimized).map_err(|error| error.to_string())?;
        let shown = path.strip_prefix(&self.options.root).unwrap_or(&path);
        let replay = format!(
            "RUST_BACKTRACE=1 cargo run --release -q -p oxi-ssl-fuzz -- replay {} {}",
            self.options.target.name,
            shown.display()
        );
        let note = format!(
            "target: {}\nkey: {key}\ndetail: {detail}\nfound after: {:.1} s, {found_at_exec} executions\ninput: {} bytes, minimized from {}\nreplay: {replay}\n",
            self.options.target.name,
            found_after.as_secs_f64(),
            minimized.len(),
            input.len(),
        );
        std::fs::write(path.with_extension("txt"), note).map_err(|error| error.to_string())?;
        println!(
            "crash: {key} after {:.1} s and {found_at_exec} executions, saved {} ({} bytes)\n  replay: {replay}",
            found_after.as_secs_f64(),
            shown.display(),
            minimized.len()
        );
        self.summary.crashes.insert(
            key,
            Crash {
                kind: kind.into(),
                detail: detail.into(),
                path,
                found_after,
                found_at_exec,
                hits: 1,
            },
        );
        Ok(())
    }

    /// The index of the first of `candidates` that crashes with `key`, run
    /// together in one child.
    fn reproduces(&mut self, candidates: &[Vec<u8>], key: &str) -> Result<Option<usize>, String> {
        let batch = self.runner.run(candidates)?;
        let failed = batch
            .failures
            .iter()
            .find(|(_, failure)| self::key(failure.kind(), &failure.detail()) == key)
            .map(|(index, _)| *index);
        if failed.is_some() {
            return Ok(failed);
        }
        Ok(match &batch.end {
            End::Died { kind, detail }
                if candidates.len() == 1 && self::key(kind, detail) == key =>
            {
                Some(0)
            }
            _ => None,
        })
    }

    /// Shrinks a crash input while it still crashes with the same key: a
    /// DER input first loses whole elements and wrappers, with every
    /// enclosing length rewritten, then every input loses ever smaller
    /// chunks of bytes. Candidates that cannot kill the
    /// child run many to a child; the others one to a child. A hang is
    /// shrunk under a quarter of the deadline, since every candidate that
    /// still hangs costs a whole one.
    fn minimize(&mut self, input: &[u8], key: &str) -> Result<Vec<u8>, String> {
        let timeout = self.runner.timeout();
        if key == "timeout" {
            self.runner
                .set_timeout((timeout / 4).max(Duration::from_millis(200)));
        }
        let minimized = self.shrink(input, key);
        self.runner.set_timeout(timeout);
        minimized
    }

    fn shrink(&mut self, input: &[u8], key: &str) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + MINIMIZE_FOR;
        let mut best = input.to_vec();
        if self.options.target.format == Format::Der {
            while Instant::now() < deadline {
                let tree = Tree::parse(&best);
                let candidates: Vec<Vec<u8>> = (0..tree.count())
                    .flat_map(|index| {
                        let mut removed = Tree::parse(&best);
                        removed.remove(index);
                        let mut unwrapped = Tree::parse(&best);
                        unwrapped.unwrap(index);
                        [removed.encode(), unwrapped.encode()]
                    })
                    .filter(|candidate| candidate.len() < best.len())
                    .collect();
                match self.first_reproducing(&candidates, key, deadline)? {
                    Some(index) => best = candidates[index].clone(),
                    None => break,
                }
            }
        }
        let mut chunk = best.len().div_ceil(2);
        while chunk > 0 && Instant::now() < deadline {
            let candidates: Vec<Vec<u8>> = (0..best.len())
                .step_by(chunk)
                .map(|start| {
                    let mut candidate = best[..start].to_vec();
                    candidate.extend_from_slice(&best[(start + chunk).min(best.len())..]);
                    candidate
                })
                .collect();
            match self.first_reproducing(&candidates, key, deadline)? {
                Some(index) => {
                    best = candidates[index].clone();
                    chunk = chunk.min(best.len().div_ceil(2));
                }
                None => chunk /= 2,
            }
        }
        Ok(best)
    }

    /// The index of the first candidate that crashes with `key`: all in one
    /// child when the crash cannot kill the child, else one to a child
    /// until `deadline`.
    fn first_reproducing(
        &mut self,
        candidates: &[Vec<u8>],
        key: &str,
        deadline: Instant,
    ) -> Result<Option<usize>, String> {
        if key.starts_with("panic") || key.starts_with("mismatch") {
            return self.reproduces(candidates, key);
        }
        for (index, candidate) in candidates.iter().enumerate() {
            if Instant::now() >= deadline {
                break;
            }
            if self
                .reproduces(std::slice::from_ref(candidate), key)?
                .is_some()
            {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }
}

/// The file name a corpus input is saved under.
pub fn corpus_name(input: &[u8]) -> String {
    format!("{:016x}", fnv(input))
}

/// Where a target's crash inputs go by default.
pub fn default_crashes(root: &Path, target: &str) -> PathBuf {
    root.join("crates/oxi-ssl-fuzz/corpus")
        .join(target)
        .join("crashes")
}

#[cfg(test)]
mod tests {
    use super::{fnv, key};

    #[test]
    fn panics_bucket_by_site() {
        assert_eq!(
            key("panic", "src/a.rs:3:9\tindex out of bounds"),
            key("panic", "src/a.rs:3:9\tindex out of bounds")
        );
        assert_ne!(
            key("panic", "src/a.rs:3:9\tx"),
            key("panic", "src/a.rs:4:9\tx")
        );
    }

    #[test]
    fn mismatches_bucket_by_what_differed() {
        assert_eq!(
            key(
                "mismatch",
                "DER: read 3 bytes, wrote 4, first difference at offset 1"
            ),
            key(
                "mismatch",
                "DER: read 9 bytes, wrote 2, first difference at offset 0"
            )
        );
    }

    #[test]
    fn fnv_matches_the_published_vector() {
        assert_eq!(fnv(b"a"), 0xaf63_dc4c_8601_ec8c);
    }
}
