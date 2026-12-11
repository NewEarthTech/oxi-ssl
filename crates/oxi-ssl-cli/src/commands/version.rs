//! `version`: print the oxi-ssl version (openssl-version(1)).
//!
//! The oracle prints its own release and build here. oxi-ssl takes the same
//! options and prints its own lines in the oracle's order and layout,
//! instead of claiming to be OpenSSL.

use super::usage_error;
use crate::Io;
use crate::keys::file::Output;
use crate::opts::{Entry, ParseError, Spec};

pub(super) const SPEC: Spec = Spec {
    command: "version",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Output options"),
        Entry::flag("a", "Show all data"),
        Entry::flag("b", "Show build date"),
        Entry::flag("d", "Show configuration directory"),
        Entry::flag("m", "Show modules directory"),
        Entry::flag("f", "Show compiler flags used"),
        Entry::flag("o", "Show some internal datatype options"),
        Entry::flag("p", "Show target build platform"),
        Entry::flag("r", "Show random seeding options"),
        Entry::flag("v", "Show library version"),
        Entry::flag("c", "Show CPU settings info"),
    ],
};

/// The lines each option prints, in the order the oracle prints them
/// whatever the order of the options. `-a` prints them all, and no option
/// prints the version alone.
fn lines() -> [(&'static str, String); 9] {
    [
        ("v", format!("oxi-ssl {}", oxi_ssl::VERSION)),
        (
            "b",
            "built on: reproducible build, date unspecified".to_string(),
        ),
        (
            "p",
            format!(
                "platform: {}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
        ),
        ("o", "options:  none".to_string()),
        ("f", "compiler: rustc".to_string()),
        // oxi-ssl reads no configuration file and loads no modules.
        ("d", "OPENSSLDIR: none".to_string()),
        ("m", "MODULESDIR: none".to_string()),
        // Every random byte comes from the operating system (ADR 0007).
        ("r", "Seeding source: os-specific".to_string()),
        // No code path depends on the CPU's instruction set.
        ("c", "CPUINFO: none".to_string()),
    ]
}

/// Runs the command.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return usage_error(SPEC.command, &SPEC, &error, io),
    };
    if let Some(extra) = parsed.params.first() {
        return usage_error(SPEC.command, &SPEC, &ParseError::Extra(extra.to_vec()), io);
    }
    let all = parsed.flag("a");
    let mut out = String::new();
    for (flag, line) in lines() {
        let asked = all || parsed.flag(flag) || (flag == "v" && parsed.opts.is_empty());
        if asked {
            out.push_str(&line);
            out.push('\n');
        }
    }
    match Output::Stdout.write_all(out.as_bytes(), io.stdout) {
        Ok(()) => 0,
        Err(error) => Output::Stdout.failed(SPEC.command, &error, io.stderr),
    }
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn version_prints_crate_version() {
        let (code, out, _) = run(&["version"], b"");
        assert_eq!((code, out), (0, format!("oxi-ssl {}\n", oxi_ssl::VERSION)));
    }

    #[test]
    fn options_print_their_lines_in_a_fixed_order() {
        let (code, out, _) = run(&["version", "-r", "-p", "-v"], b"");
        let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        assert_eq!(
            (code, out),
            (
                0,
                format!(
                    "oxi-ssl {}\nplatform: {platform}\nSeeding source: os-specific\n",
                    oxi_ssl::VERSION
                )
            )
        );
    }

    #[test]
    fn all_prints_every_line() {
        let (code, out, _) = run(&["version", "-a"], b"");
        let starts: Vec<&str> = out
            .lines()
            .map(|line| line.split(':').next().unwrap_or_default())
            .collect();
        assert_eq!(
            (code, starts),
            (
                0,
                vec![
                    out.lines().next().unwrap_or_default(),
                    "built on",
                    "platform",
                    "options",
                    "compiler",
                    "OPENSSLDIR",
                    "MODULESDIR",
                    "Seeding source",
                    "CPUINFO"
                ]
            )
        );
    }

    #[test]
    fn version_rejects_an_unknown_option_and_a_parameter() {
        let (code, _, err) = run(&["version", "-x"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "version: Unknown option: -x\nversion: Use -help for summary.\n"
            )
        );
        let (code, _, err) = run(&["version", "extra"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "version: Extra option: \"extra\"\nversion: Use -help for summary.\n"
            )
        );
    }

    #[test]
    fn dash_version_and_dash_help_run_the_commands() {
        let version = run(&["version"], b"");
        for flag in ["-v", "--v", "-version", "--version"] {
            assert_eq!(run(&[flag, "extra"], b""), version, "{flag}");
        }
        let help = run(&["help"], b"");
        for flag in ["-h", "--h", "-help", "--help"] {
            assert_eq!(run(&[flag, "-x"], b""), help, "{flag}");
        }
        for name in ["-H", "-vers", "---help", "-", "--", "-v=1"] {
            assert_eq!(
                run(&[name], b""),
                (
                    1,
                    String::new(),
                    format!("Invalid command '{name}'; type \"help\" for a list.\n")
                ),
                "{name}"
            );
        }
    }
}
