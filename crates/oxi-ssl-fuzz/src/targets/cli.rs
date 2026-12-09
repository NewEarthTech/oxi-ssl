//! The CLI option parser, the commands it runs, and the `verify` command.

use oxi_ssl_cli::Io;
use oxi_ssl_cli::keys::signed_magnitude;
use oxi_ssl_cli::opts::{self, Entry, Spec, Token, Value};

use super::Outcome;

/// An option table with every kind of value the parser knows, the lone
/// `-` that `dgst` lists, and a parameter.
const SPEC: Spec = Spec {
    command: "fuzz",
    usage: "[options] [file...]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::flag("hex", "A flag"),
        Entry::opt("", Value::None, "Any supported digest"),
        Entry::Section("Values"),
        Entry::opt("name", Value::Str, "A string"),
        Entry::opt("in", Value::InFile, "An input file"),
        Entry::opt("out", Value::OutFile, "An output file"),
        Entry::opt("inform", Value::Format, "A format"),
        Entry::opt("num", Value::Positive, "A positive number"),
        Entry::opt("offset", Value::Int, "A number"),
        Entry::Param("file", "Files to read"),
    ],
};

/// The commands the target runs, only in a sandbox, which read their
/// options before they do anything else. None of them is `rand`, whose output size the arguments
/// set.
const COMMANDS: [&str; 7] = [
    "help", "list", "version", "dgst", "genpkey", "pkey", "pkeyutl",
];

/// SLH-DSA s-set identifiers: making, checking, or signing with one of
/// their keys takes seconds in a coverage build.
const SLOW_SETS: [&str; 6] = [
    "2.16.840.1.101.3.4.3.20",
    "2.16.840.1.101.3.4.3.22",
    "2.16.840.1.101.3.4.3.24",
    "2.16.840.1.101.3.4.3.26",
    "2.16.840.1.101.3.4.3.28",
    "2.16.840.1.101.3.4.3.30",
];

/// Whether an argument could name a file outside the working directory,
/// which the child keeps read-only and stocked with the target's key
/// files.
pub(crate) fn escapes(arg: &str) -> bool {
    arg.starts_with('/')
        || ["=/", ":/", "..", "\\", "~"]
            .iter()
            .any(|part| arg.contains(part))
}

pub(crate) fn slow(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    (lower.contains("slh")
        && ["128s", "192s", "256s"]
            .iter()
            .any(|set| lower.contains(set)))
        || SLOW_SETS.iter().any(|oid| lower.contains(oid))
}

/// The most output `-xoflen` may ask for: a coverage build squeezes SHAKE
/// about 25 times slower than a release build, so 92 MB of output, which a
/// release build writes in 0.4 s, would pass the deadline.
const MAX_XOFLEN: i64 = 1 << 16;

/// Whether `-xoflen` asks for more than [`MAX_XOFLEN`] bytes.
fn long_output(args: &[Vec<u8>]) -> bool {
    args.iter().enumerate().any(|(index, arg)| {
        let name = arg
            .strip_prefix(b"--")
            .or_else(|| arg.strip_prefix(b"-"))
            .unwrap_or(arg);
        let Some(after) = name.strip_prefix(b"xoflen") else {
            return false;
        };
        let value = match after.split_first() {
            Some((b'=', value)) => Some(value),
            None => args.get(index + 1).map(Vec::as_slice),
            Some(_) => None,
        };
        value.is_some_and(|value| opts::integer(value).is_ok_and(|n| n > MAX_XOFLEN))
    })
}

/// The longest prime `genpkey -genparam` may ask for, read as genpkey
/// reads it: a coverage build makes the default 2,048-bit DH safe prime
/// in more than the deadline.
const MAX_PARAMGEN_BITS: u64 = 512;

/// Whether `args` generate new DH or DHX parameters longer than
/// [`MAX_PARAMGEN_BITS`]: `genpkey -genparam` naming no group or curve,
/// whose last `pbits` or `dh_paramgen_prime_len` is not at most that long.
fn costly_paramgen(args: &[Vec<u8>]) -> bool {
    let option = |arg: &Vec<u8>| {
        let name = arg.strip_prefix(b"-").unwrap_or(arg);
        name.strip_prefix(b"-").unwrap_or(name).to_vec()
    };
    if args.first().map(Vec::as_slice) != Some(b"genpkey")
        || !args.iter().any(|arg| option(arg) == b"genparam")
    {
        return false;
    }
    let named = args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        [&b"group:"[..], b"curve:", b"dh_param:", b"dh_rfc5114:"]
            .iter()
            .any(|key| lower.windows(key.len()).any(|window| window == *key))
    });
    let bits = args.iter().rev().find_map(|arg| {
        arg.strip_prefix(b"pbits:")
            .or_else(|| arg.strip_prefix(b"dh_paramgen_prime_len:"))
    });
    let short = bits.is_some_and(
        |bits| matches!(signed_magnitude(bits), Some((false, bits)) if bits <= MAX_PARAMGEN_BITS),
    );
    !named && !short
}

/// The longest RSA key `genpkey` may make: a coverage build makes the
/// default 2,048-bit key within the deadline, and the longest the library
/// makes, 16,384 bits, in minutes.
const MAX_RSA_KEYGEN_BITS: u64 = 2048;

/// Whether `args` make an RSA key longer than [`MAX_RSA_KEYGEN_BITS`]:
/// `genpkey` whose last `rsa_keygen_bits` or `bits`, given alone or after
/// an option's `=`, is longer once read as genpkey reads it, keeping the
/// low 32 bits.
fn costly_rsa_keygen(args: &[Vec<u8>]) -> bool {
    if args.first().map(Vec::as_slice) != Some(b"genpkey") {
        return false;
    }
    let bits = args.iter().rev().find_map(|arg| {
        let value = arg.rsplit(|&byte| byte == b'=').next()?;
        value
            .strip_prefix(b"rsa_keygen_bits:")
            .or_else(|| value.strip_prefix(b"bits:"))
    });
    bits.and_then(signed_magnitude)
        .is_some_and(|(_, bits)| bits & u64::from(u32::MAX) > MAX_RSA_KEYGEN_BITS)
}

/// Whether the target runs `args` as a command: a command it knows, with
/// no argument that reaches outside the working directory, asks for an
/// SLH-DSA s-set key, asks for more output than the deadline allows, or
/// generates long DH parameters, or makes a long RSA key.
fn runs(args: &[Vec<u8>]) -> bool {
    args.first()
        .is_some_and(|command| COMMANDS.iter().any(|known| known.as_bytes() == command))
        && args.iter().all(|arg| {
            let text = String::from_utf8_lossy(arg);
            !escapes(&text) && !slow(&text)
        })
        && !long_output(args)
        && !costly_paramgen(args)
        && !costly_rsa_keygen(args)
}

pub(crate) fn run(input: &[u8]) -> Outcome {
    let args: Vec<Vec<u8>> = input.split(|&byte| byte == 0).map(<[u8]>::to_vec).collect();
    match SPEC.parse(&args) {
        Ok(parsed) => {
            let _ = (
                parsed.flag("hex"),
                parsed.value("out"),
                parsed.value("name"),
            );
        }
        Err(error) => {
            let _ = error.lines();
        }
    }
    let mut parser = SPEC.parser(&args);
    for token in parser.by_ref() {
        if let Ok(Token::Unlisted(name)) = token
            && let Ok(name) = std::str::from_utf8(name)
        {
            let _ = oxi_ssl_hash::Algorithm::from_name(name);
        }
    }
    let _ = parser.params();
    for arg in &args {
        let _ = (opts::integer(arg), opts::FileFormat::parse(arg));
    }
    if runs(&args) && crate::sandbox::inside() {
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: oxi_ssl_cli::Stdin::new(&mut &[][..]),
                stdout: &mut std::io::sink(),
                stderr: &mut std::io::sink(),
            },
        );
    }
    Outcome::Accepted
}

/// Where the fixture trees live, under the repository root.
const ORACLE: &str = "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/";

/// The fixture cases `cli-verify` copies into its sandbox, each under its
/// folder's name, from trees whose `verdicts.tsv` gives their command
/// lines: chains with CRLs, deltas, critical extensions, CRL scopes and
/// reasons, competing CRLs, and CRL times; and chains with policies,
/// identities, name constraints, purposes, an ML-DSA key, and a hashed
/// directory.
pub(crate) const VERIFY_FILES: [(&str, &str); 19] = [
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/basic/good",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/basic/leaf-revoked",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/delta/base-and-delta",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/crit/ignore-critical",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/scope/dp-match",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/reasons/some",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/select/newer-wins",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-crl/revocation/time/at-next-update",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/policy/mapping",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/policy/require-explicit",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/host/wildcard-leftmost",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/host/ipv4",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/host/email-san",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/nc/dirname-permitted-int-in",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/purpose/codesign",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/purpose/any-eku",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/level/ml-dsa-44",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/path/capath-root-a",
        "*",
    ),
    (
        "crates/oxi-ssl-conformance/vectors/oracle/4.1.1/x509-path/path/capath-root-a/capath",
        "*",
    ),
];

/// The arguments the target puts before the input's: the command, and
/// the flags that keep it off the system's certificate file and folder,
/// which lie outside the sandbox and differ from machine to machine.
const VERIFY_PREFIX: [&str; 3] = ["verify", "-no-CAfile", "-no-CApath"];

/// `verify` with NUL-separated arguments after [`VERIFY_PREFIX`], run in a
/// sandbox stocked with [`VERIFY_CASES`]' files, and only when no argument
/// reaches outside it.
pub(crate) fn verify(input: &[u8]) -> Outcome {
    let mut args: Vec<Vec<u8>> = VERIFY_PREFIX
        .iter()
        .map(|arg| arg.as_bytes().to_vec())
        .collect();
    args.extend(input.split(|&byte| byte == 0).map(<[u8]>::to_vec));
    let inside = args
        .iter()
        .all(|arg| !escapes(&String::from_utf8_lossy(arg)));
    if inside && crate::sandbox::inside() {
        let _ = oxi_ssl_cli::commands::dispatch(
            &args,
            &mut Io {
                stdin: oxi_ssl_cli::Stdin::new(&mut &[][..]),
                stdout: &mut std::io::sink(),
                stderr: &mut std::io::sink(),
            },
        );
    }
    Outcome::Accepted
}

/// Command lines for `verify` that the fixtures' own do not hold.
const VERIFY_EXTRAS: [&str; 8] = [
    "-help",
    "",
    "-trusted good/trusted.pem -untrusted good/untrusted.pem -show_chain good/leaf.pem",
    "-trusted good/trusted.pem -CAfile good/trusted.pem good/leaf.pem",
    "-CAstore file:good/trusted.pem -untrusted good/untrusted.pem -attime 1780272000 good/leaf.pem",
    "-CAfile good/trusted.pem -untrusted good/untrusted.pem -attime 1780272000 -nameopt RFC2253 -show_chain -verify_name ssl_server -verify_depth 0 good/leaf.pem good/untrusted.pem",
    "-CAfile mapping/trusted.pem -untrusted mapping/untrusted.pem -attime 1780272000 -policy_print -explicit_policy -policy 1.3.6.1.4.1.99999.1 mapping/leaf.pem",
    "-CApath capath -attime 1780272000 -crl_check -auth_level 2 -no_check_time capath-root-a/leaf.pem",
];

/// Each fixture command line of [`VERIFY_FILES`]' cases from its tree's
/// `verdicts.tsv`, its files named where the sandbox holds them, and
/// [`VERIFY_EXTRAS`].
pub(crate) fn verify_seeds() -> Vec<Vec<u8>> {
    let root = crate::repository_root();
    let mut seeds = Vec::new();
    for (dir, _) in VERIFY_FILES {
        let Some((tree, case)) = dir
            .strip_prefix(ORACLE)
            .and_then(|rest| rest.split_once('/'))
        else {
            continue;
        };
        let Ok(verdicts) =
            std::fs::read_to_string(root.join(ORACLE).join(tree).join("verdicts.tsv"))
        else {
            continue;
        };
        let folder = case.rsplit('/').next().unwrap_or(case);
        for line in verdicts.lines() {
            let mut fields = line.split('\t');
            if fields.next() != Some(case) {
                continue;
            }
            let Some(args) = fields.next() else {
                continue;
            };
            let args: Vec<String> = args
                .split(' ')
                .map(|arg| {
                    if root.join(dir).join(arg).is_file() {
                        format!("{folder}/{arg}")
                    } else {
                        arg.to_string()
                    }
                })
                .collect();
            seeds.push(args.join("\0").into_bytes());
        }
    }
    seeds.extend(
        VERIFY_EXTRAS
            .iter()
            .map(|line| line.replace(' ', "\0").into_bytes()),
    );
    seeds
}

#[cfg(test)]
mod tests {
    use super::{VERIFY_FILES, runs, verify_seeds};

    fn args(text: &str) -> Vec<Vec<u8>> {
        text.split(' ').map(|arg| arg.as_bytes().to_vec()).collect()
    }

    /// Every file a `verify` seed names is one the sandbox holds: a file
    /// of the case folder it names, or a case folder itself.
    #[test]
    fn verify_seeds_name_files_the_sandbox_holds() {
        let root = crate::repository_root();
        let held: Vec<std::path::PathBuf> =
            VERIFY_FILES.iter().map(|(dir, _)| root.join(dir)).collect();
        let seeds = verify_seeds();
        assert!(seeds.len() > 80, "{} seeds", seeds.len());
        let mut files = 0;
        for seed in &seeds {
            for arg in seed.split(|&byte| byte == 0) {
                let arg = String::from_utf8_lossy(arg);
                let Some((folder, file)) = arg.split_once('/') else {
                    continue;
                };
                let folder = folder.strip_prefix("file:").unwrap_or(folder);
                assert!(
                    held.iter()
                        .any(|dir| dir.ends_with(folder) && dir.join(file).is_file()),
                    "{arg}"
                );
                files += 1;
            }
        }
        assert!(files > 200, "{files} files named");
    }

    #[test]
    fn key_commands_with_relative_files_run() {
        assert!(runs(&args("dgst -sign keys/ED25519.pem -hex keys/msg.txt")));
    }

    #[test]
    fn absolute_and_parent_paths_do_not_run() {
        assert!(!runs(&args("pkey -in /etc/passwd")));
        assert!(!runs(&args("pkey -out=/tmp/x")));
        assert!(!runs(&args("pkey -in ../x")));
    }

    #[test]
    fn slh_dsa_s_sets_do_not_run() {
        assert!(!runs(&args("genpkey -algorithm SLH-DSA-SHAKE-192s")));
        assert!(!runs(&args("genpkey -algorithm 2.16.840.1.101.3.4.3.24")));
    }

    #[test]
    fn long_xof_output_does_not_run() {
        assert!(!runs(&args("dgst -shake128 -xoflen 92337203")));
        assert!(!runs(&args("dgst -shake128 -xoflen=92337203")));
        assert!(runs(&args("dgst -shake128 -xoflen 64")));
    }

    #[test]
    fn long_dh_parameter_generation_does_not_run() {
        assert!(!runs(&args("genpkey -genparam -algorithm DH")));
        assert!(!runs(&args(
            "genpkey -genparam -algorithm DHX -pkeyopt pbits:2048"
        )));
        assert!(!runs(&args(
            "genpkey -genparam -algorithm DH -pkeyopt pbits:512 -pkeyopt pbits:4096"
        )));
        assert!(runs(&args(
            "genpkey -genparam -algorithm DH -pkeyopt pbits:512"
        )));
        assert!(runs(&args(
            "genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048"
        )));
        assert!(runs(&args(
            "genpkey -genparam -algorithm EC -pkeyopt group:P-256"
        )));
        assert!(runs(&args(
            "genpkey -algorithm DH -pkeyopt group:ffdhe2048"
        )));
    }

    #[test]
    fn long_rsa_keys_are_not_made() {
        for line in [
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:16384",
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2049",
            "genpkey -algorithm RSA-PSS -pkeyopt bits:0x1000",
            "genpkey -algorithm RSA -pkeyopt=rsa_keygen_bits:4096",
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:512 -pkeyopt rsa_keygen_bits:8192",
        ] {
            assert!(!runs(&args(line)), "{line}");
        }
        for line in [
            "genpkey -algorithm RSA",
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048",
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:8192 -pkeyopt rsa_keygen_bits:1024",
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4294969344",
            "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:x",
        ] {
            assert!(runs(&args(line)), "{line}");
        }
    }

    #[test]
    fn rand_does_not_run() {
        assert!(!runs(&args("rand 2147483647")));
    }
}
