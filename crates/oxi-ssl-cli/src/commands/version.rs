//! `version`: print the oxi-ssl version.
//!
//! The oracle prints its own release here. oxi-ssl prints its own version and
//! the OpenSSL line it targets instead of claiming to be OpenSSL.

use crate::Io;
use crate::opts::{Entry, Opt, Spec, Value};

const SPEC: Spec = Spec {
    command: "version",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::Opt(Opt {
            name: "help",
            value: Value::None,
            help: "Display this summary",
        }),
    ],
};

/// Runs the command.
pub fn run(args: &[String], io: &mut Io<'_>) -> u8 {
    if let Err(error) = SPEC.parse(args) {
        return super::usage_error(&SPEC, &error, io);
    }
    match writeln!(io.stdout, "oxi-ssl {}", oxi_ssl::VERSION) {
        Ok(()) => 0,
        Err(_) => 1,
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
    fn version_rejects_unknown_option() {
        let (code, _, err) = run(&["version", "-x"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "version: Unknown option: -x\nversion: Use -help for summary.\n"
            )
        );
    }
}
