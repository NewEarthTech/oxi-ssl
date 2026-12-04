//! `help`: list the commands.

use super::STANDARD;
use crate::Io;
use crate::opts::{Entry, Opt, Spec, Value};

const SPEC: Spec = Spec {
    command: "help",
    usage: "[options] [command]",
    entries: &[
        Entry::Section("General options"),
        Entry::Opt(Opt {
            name: "help",
            value: Value::None,
            help: "Display this summary",
        }),
        Entry::Param("command", "Name of command to display"),
    ],
};

/// Width of one column of command names, as the oracle prints them.
const COLUMN: usize = 18;
/// Command names per line.
const COLUMNS: usize = 4;

/// Runs the command.
pub fn run(args: &[String], io: &mut Io<'_>) -> u8 {
    let parsed = match SPEC.parse(args) {
        Ok(parsed) => parsed,
        Err(error) => return super::usage_error(&SPEC, &error, io),
    };
    if let Some(name) = parsed.params.first() {
        let forwarded = [name.clone(), "-help".to_string()];
        return super::dispatch(&forwarded, io);
    }
    let _ = io.stderr.write_all(listing().as_bytes());
    0
}

fn listing() -> String {
    let mut out = String::from("help:\n\nStandard commands\n");
    for row in STANDARD.chunks(COLUMNS) {
        for command in row {
            out.push_str(&format!("{:<COLUMN$}", command.name));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn help_lists_commands_on_stderr() {
        let (code, out, err) = run(&["help"], b"");
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (
                0,
                "",
                "help:\n\nStandard commands\nhelp              version           \n"
            )
        );
    }

    #[test]
    fn help_with_command_shows_its_summary() {
        let (code, _, err) = run(&["help", "version"], b"");
        assert_eq!((code, err.starts_with("Usage: version")), (0, true));
    }
}
