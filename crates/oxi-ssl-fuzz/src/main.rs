//! The `oxi-ssl-fuzz` command line.
//!
//! ```text
//! oxi-ssl-fuzz list
//! oxi-ssl-fuzz run <target> [--cpu-seconds N] [--seed N] [--timeout-ms N]
//!                  [--memory-mb N] [--out DIR] [--crashes DIR]
//!                  [--log-every N] [--batch N] [--blind]
//! oxi-ssl-fuzz replay <target> <file>...
//! oxi-ssl-fuzz seeds <target> [--generated DIR]
//! oxi-ssl-fuzz cmin <target> <out-dir> <file or directory>...
//! oxi-ssl-fuzz tmin <target> <file>
//! oxi-ssl-fuzz child <target>
//! ```

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use oxi_ssl_fuzz::targets::{self, Invariant, Outcome, TARGETS, Target};
use oxi_ssl_fuzz::{child, engine, sandbox, seeds};

const USAGE: &str = "usage: oxi-ssl-fuzz list | run <target> [options] | replay <target> <file>... | seeds <target> [--generated DIR] | cmin <target> <out-dir> <file>... | tmin <target> <file> | child <target>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("list") => {
            for target in TARGETS {
                let checks = match target.invariant {
                    Invariant::NoPanic => "no panic",
                    Invariant::RoundTrip => "no panic, round trip",
                };
                println!("{:<12} {:<22} {}", target.name, checks, target.about);
            }
            Ok(ExitCode::SUCCESS)
        }
        Some("child") => target_arg(&args).and_then(|target| {
            child::serve(target)
                .map(|()| ExitCode::SUCCESS)
                .map_err(|error| error.to_string())
        }),
        Some("replay") => target_arg(&args).map(|target| replay(target, &args[2..])),
        Some("seeds") => target_arg(&args).and_then(|target| print_seeds(target, &args[2..])),
        Some("run") => target_arg(&args).and_then(|target| run(target, &args[2..])),
        Some("cmin") => target_arg(&args).and_then(|target| cmin(target, &args[2..])),
        Some("tmin") => target_arg(&args).and_then(|target| tmin(target, &args[2..])),
        _ => Err(USAGE.into()),
    };
    result.unwrap_or_else(|error| {
        eprintln!("oxi-ssl-fuzz: {error}");
        ExitCode::from(2)
    })
}

/// Prints the target's seed files, and with `--generated DIR` also writes
/// the seeds it makes itself into DIR and prints their paths, so a replay
/// starts from what a run starts from.
fn print_seeds(target: &'static Target, args: &[String]) -> Result<ExitCode, String> {
    let generated = match args {
        [] => None,
        [flag, dir] if flag == "--generated" => Some(PathBuf::from(dir)),
        _ => return Err(USAGE.into()),
    };
    for pattern in target.seeds {
        for path in seeds::glob(&oxi_ssl_fuzz::repository_root(), pattern) {
            println!("{}", path.display());
        }
    }
    if let Some(dir) = generated {
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        for input in (target.generate)() {
            let path = dir.join(engine::corpus_name(&input));
            std::fs::write(&path, &input).map_err(|error| error.to_string())?;
            println!("{}", path.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn target_arg(args: &[String]) -> Result<&'static Target, String> {
    let name = args.get(1).ok_or(USAGE)?;
    targets::find(name).ok_or_else(|| format!("no target {name}; `oxi-ssl-fuzz list` names them"))
}

/// Runs each file through the target in this process, with no
/// `catch_unwind`, so a panic prints its backtrace. A target with files of
/// its own, which may run commands that write files, replays in a child in
/// a fresh sandbox under `target/fuzz/`, never in the caller's directory.
fn replay(target: &'static Target, files: &[String]) -> ExitCode {
    if !target.files.is_empty() && !sandbox::inside() {
        return replay_in_sandbox(target, files).unwrap_or_else(|error| {
            eprintln!("oxi-ssl-fuzz: {error}");
            ExitCode::from(2)
        });
    }
    let mut code = ExitCode::SUCCESS;
    for file in files {
        let Ok(input) = std::fs::read(file) else {
            eprintln!("{file}: cannot read");
            code = ExitCode::from(2);
            continue;
        };
        match (target.run)(&input) {
            Outcome::Mismatch(detail) => {
                println!("{file}: mismatch: {detail}");
                code = ExitCode::FAILURE;
            }
            outcome => println!("{file}: {outcome:?}"),
        }
    }
    code
}

fn replay_in_sandbox(target: &'static Target, files: &[String]) -> Result<ExitCode, String> {
    let root = oxi_ssl_fuzz::repository_root();
    let place = root.join(format!("target/fuzz/replay-{}", std::process::id()));
    let sandbox =
        sandbox::Sandbox::create(&place, &root, target.files).map_err(|error| error.to_string())?;
    let absolute: Vec<PathBuf> = files
        .iter()
        .map(|file| std::path::absolute(file).unwrap_or_else(|_| PathBuf::from(file)))
        .collect();
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let status = std::process::Command::new(exe)
        .arg("replay")
        .arg(target.name)
        .args(&absolute)
        .current_dir(sandbox.path())
        .env(sandbox::MARKER, sandbox.path())
        .status()
        .map_err(|error| error.to_string())?;
    drop(sandbox);
    let _ = std::fs::remove_dir(&place);
    Ok(if status.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(u8::try_from(status.code().unwrap_or(1)).unwrap_or(1))
    })
}

fn options(target: &'static Target) -> Result<engine::Options, String> {
    let root = oxi_ssl_fuzz::repository_root()
        .canonicalize()
        .map_err(|error| error.to_string())?;
    Ok(engine::Options {
        target,
        cpu_budget: Duration::from_secs(60),
        seed: 0,
        out: root.join("target/fuzz/out").join(target.name),
        crashes: engine::default_crashes(&root, target.name),
        root,
        timeout: Duration::from_millis(target.timeout_ms),
        memory: target.memory_mb << 20,
        log_every: Duration::from_secs(10),
        batch: None,
        blind: false,
    })
}

fn run(target: &'static Target, args: &[String]) -> Result<ExitCode, String> {
    let mut options = options(target)?;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        if flag == "--blind" {
            options.blind = true;
            continue;
        }
        let value = rest.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let number = || {
            value
                .parse::<u64>()
                .map_err(|_| format!("{flag}: not a number: {value}"))
        };
        match flag.as_str() {
            "--cpu-seconds" => options.cpu_budget = Duration::from_secs(number()?),
            "--seed" => options.seed = number()?,
            "--timeout-ms" => options.timeout = Duration::from_millis(number()?),
            "--memory-mb" => options.memory = number()? << 20,
            "--log-every" => options.log_every = Duration::from_secs(number()?.max(1)),
            "--batch" => options.batch = Some(usize::try_from(number()?.max(1)).unwrap_or(1)),
            "--out" => options.out = PathBuf::from(value),
            "--crashes" => options.crashes = PathBuf::from(value),
            _ => return Err(format!("unknown option {flag}\n{USAGE}")),
        }
    }
    let summary = engine::run(&options)?;
    println!(
        "summary: target={} cpu_seconds={:.0} wall_seconds={:.0} execs={} spawns={} corpus={} counters={}/{} crashes={}",
        target.name,
        summary.cpu.as_secs_f64(),
        summary.wall.as_secs_f64(),
        summary.execs,
        summary.spawns,
        summary.corpus,
        summary.covered,
        summary.counters,
        summary.crashes.len()
    );
    for (key, crash) in &summary.crashes {
        println!(
            "crash: {key} ({}): {} hits, first after {:.1} s of wall time and {} executions, saved {}\n  {}",
            crash.kind,
            crash.hits,
            crash.found_after.as_secs_f64(),
            crash.found_at_exec,
            crash.path.display(),
            crash.detail
        );
    }
    Ok(if summary.crashes.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Writes to `out-dir` the files, of those given or in the directories
/// given, that reach a counter the target's seeds and the smaller files do
/// not.
fn cmin(target: &'static Target, args: &[String]) -> Result<ExitCode, String> {
    let (out, files) = args.split_first().ok_or(USAGE)?;
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let layout =
        oxi_ssl_fuzz::profile::Layout::of_binary(&exe).map_err(|error| error.to_string())?;
    let root = oxi_ssl_fuzz::repository_root();
    let seeds: Vec<Vec<u8>> = target
        .seeds
        .iter()
        .flat_map(|pattern| seeds::glob(&root, pattern))
        .filter_map(|path| std::fs::read(path).ok())
        .chain((target.generate)())
        .collect();
    let inputs: Vec<Vec<u8>> = files
        .iter()
        .flat_map(|file| {
            let path = PathBuf::from(file);
            if path.is_dir() {
                seeds::glob(&path, "*")
            } else {
                vec![path]
            }
        })
        .filter_map(|path| std::fs::read(path).ok())
        .collect();
    let work = std::env::temp_dir().join(format!("oxi-ssl-fuzz-cmin-{}", std::process::id()));
    let kept = oxi_ssl_fuzz::cmin::minimize(target, exe, layout, work.clone(), &seeds, &inputs)?;
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(out).map_err(|error| error.to_string())?;
    for input in &kept {
        std::fs::write(PathBuf::from(out).join(engine::corpus_name(input)), input)
            .map_err(|error| error.to_string())?;
    }
    println!(
        "cmin: kept {} of {} inputs, {} bytes",
        kept.len(),
        inputs.len(),
        kept.iter().map(Vec::len).sum::<usize>()
    );
    Ok(ExitCode::SUCCESS)
}

/// Shrinks a saved crash input again, as a run shrinks a new one, and
/// writes the result next to it with `.min` added to its name.
fn tmin(target: &'static Target, args: &[String]) -> Result<ExitCode, String> {
    let file = args.first().ok_or(USAGE)?;
    let input = std::fs::read(file).map_err(|error| format!("{file}: {error}"))?;
    let mut options = options(target)?;
    options.out = std::env::temp_dir().join(format!("oxi-ssl-fuzz-tmin-{}", std::process::id()));
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let result = engine::minimize_input(&options, exe, &input);
    let _ = std::fs::remove_dir_all(&options.out);
    let Some((key, smaller)) = result? else {
        println!("{file}: does not crash alone");
        return Ok(ExitCode::FAILURE);
    };
    let out = format!("{file}.min");
    std::fs::write(&out, &smaller).map_err(|error| error.to_string())?;
    println!(
        "{key}: {} bytes to {}, saved {out}",
        input.len(),
        smaller.len()
    );
    Ok(ExitCode::SUCCESS)
}
