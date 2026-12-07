//! Configuration files (config(5)) and the extension sections in them
//! (x509v3_config(5)).

use oxi_ssl_cli::config::{Config, Environment};
use oxi_ssl_cli::x509v3::{self, Build};

use super::Outcome;

/// An environment of two fixed variables, so a run does not depend on the
/// process's.
struct Fixed;

impl Environment for Fixed {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        match name {
            b"HOME" => Some(b"/home/fuzz".to_vec()),
            b"OXI" => Some(b"value".to_vec()),
            _ => None,
        }
    }
}

/// Reads the input as a configuration file, then builds every section of
/// it as an extension section in the check pass, as `x509 -extfile`
/// checks one before it signs.
pub fn run(input: &[u8]) -> Outcome {
    let Ok(config) = Config::parse_with(input, &Fixed) else {
        return Outcome::Rejected;
    };
    for section in config.sections() {
        let _ = x509v3::build(&config, section.name(), Build::Check, Vec::new());
    }
    Outcome::Accepted
}
