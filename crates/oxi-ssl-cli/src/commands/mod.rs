//! The command table and the dispatcher.

mod help;
mod version;

use crate::Io;
use crate::opts::{ParseError, Spec};

/// One `oxi-ssl` subcommand.
pub struct Command {
    /// The name typed after `oxi-ssl`.
    pub name: &'static str,
    /// Runs the command on the arguments after its name and returns the exit code.
    pub run: fn(&[String], &mut Io<'_>) -> u8,
}

/// Every standard command, in the order `help` lists them.
pub const STANDARD: &[Command] = &[
    Command {
        name: "help",
        run: help::run,
    },
    Command {
        name: "version",
        run: version::run,
    },
];

/// Run the command `args[0]` with the rest of `args`.
///
/// With no arguments the oracle starts an interactive prompt when stdin is a
/// terminal and otherwise prints the command list, so `oxi-ssl` prints the list.
pub fn dispatch(args: &[String], io: &mut Io<'_>) -> u8 {
    let Some((name, rest)) = args.split_first() else {
        return help::run(&[], io);
    };
    match STANDARD.iter().find(|command| command.name == name) {
        Some(command) => (command.run)(rest, io),
        None => {
            let _ = writeln!(
                io.stderr,
                "Invalid command '{name}'; type \"help\" for a list."
            );
            1
        }
    }
}

/// Report a command-line error the way the oracle does and return the exit code.
///
/// `-help` prints the summary and exits 0. Every other error prints its lines,
/// each prefixed with the command name, then the usage hint, and exits 1.
pub fn usage_error(spec: &Spec, error: &ParseError, io: &mut Io<'_>) -> u8 {
    if *error == ParseError::Help {
        let _ = io.stderr.write_all(spec.help().as_bytes());
        return 0;
    }
    for line in error.lines() {
        let _ = writeln!(io.stderr, "{}: {line}", spec.command);
    }
    let _ = writeln!(io.stderr, "{}: Use -help for summary.", spec.command);
    1
}

#[cfg(test)]
pub(crate) mod testing {
    use crate::Io;

    /// Run `args` in process with `stdin`, returning (exit code, stdout, stderr).
    pub fn run(args: &[&str], stdin: &[u8]) -> (u8, String, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut input = stdin;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = super::dispatch(
            &args,
            &mut Io {
                stdin: &mut input,
                stdout: &mut out,
                stderr: &mut err,
            },
        );
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::run;

    #[test]
    fn unknown_command_names_it_and_fails() {
        let (code, _, err) = run(&["nosuchcmd"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "Invalid command 'nosuchcmd'; type \"help\" for a list.\n"
            )
        );
    }
}
