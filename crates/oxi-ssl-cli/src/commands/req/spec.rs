//! The option table of `req`, in the order its `-help` lists it.

use crate::opts::{Entry, Spec, Value};

/// `req`'s options.
pub const SPEC: Spec = Spec {
    command: "req",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt(
            "cipher",
            Value::Str,
            "Specify the cipher for private key encryption",
        ),
        Entry::opt(
            "in",
            Value::InFile,
            "X.509 request input file (default stdin)",
        ),
        Entry::opt(
            "inform",
            Value::PemDer,
            "CSR input format to use (PEM or DER; by default try PEM first)",
        ),
        Entry::flag("verify", "Verify self-signature on the request"),
        Entry::Section("Certificate options"),
        Entry::flag("new", "New request"),
        Entry::opt("config", Value::InFile, "Request template file"),
        Entry::opt(
            "section",
            Value::Str,
            "Config section to use (default \"req\")",
        ),
        Entry::flag("utf8", "Input characters are UTF8 (default ASCII)"),
        Entry::opt(
            "nameopt",
            Value::Str,
            "Certificate subject/issuer name printing options",
        ),
        Entry::opt("reqopt", Value::Str, "Various request text options"),
        Entry::flag("text", "Text form of request"),
        Entry::flag(
            "x509",
            "Output an X.509 certificate structure instead of a cert request",
        ),
        Entry::flag("x509v1", "Request cert generation with X.509 version 1"),
        Entry::opt(
            "CA",
            Value::InFile,
            "Issuer cert to use for signing a cert, implies -x509",
        ),
        Entry::opt(
            "CAkey",
            Value::Str,
            "Issuer private key to use with -CA; default is -CA arg\n                       (Required by some CA's)",
        ),
        Entry::opt(
            "subj",
            Value::Str,
            "Set or modify subject of request or cert",
        ),
        Entry::flag("subject", "Print the subject of the output request or cert"),
        Entry::flag(
            "multivalue-rdn",
            "Deprecated; multi-valued RDNs support is always on.",
        ),
        Entry::opt(
            "not_before",
            Value::Str,
            "[CC]YYMMDDHHMMSSZ value for notBefore certificate field",
        ),
        Entry::opt(
            "not_after",
            Value::Str,
            "[CC]YYMMDDHHMMSSZ value for notAfter certificate field, overrides -days",
        ),
        Entry::opt(
            "days",
            Value::Positive,
            "Number of days certificate is valid for",
        ),
        Entry::opt("set_serial", Value::Str, "Serial number to use"),
        Entry::opt(
            "copy_extensions",
            Value::Str,
            "copy extensions from request when using -x509",
        ),
        Entry::opt(
            "extensions",
            Value::Str,
            "Cert or request extension section (override value in config file)",
        ),
        Entry::opt("reqexts", Value::Str, "An alias for -extensions"),
        Entry::opt(
            "addext",
            Value::Str,
            "Additional cert extension key=value pair (may be given more than once)",
        ),
        Entry::flag(
            "precert",
            "Add a poison extension to generated cert (implies -new)",
        ),
        Entry::Section("Keys and Signing options"),
        Entry::opt(
            "key",
            Value::Str,
            "Key for signing, and to include unless -in given",
        ),
        Entry::opt("keyform", Value::Format, "Key file format (DER/PEM)"),
        Entry::flag("pubkey", "Output public key"),
        Entry::opt("keyout", Value::OutFile, "File to write private key to"),
        Entry::opt(
            "passin",
            Value::Str,
            "Private key and certificate password source",
        ),
        Entry::opt("passout", Value::Str, "Output file pass phrase source"),
        Entry::opt(
            "newkey",
            Value::Str,
            "Generate new key with [<alg>:]<nbits> or <alg>[:<file>] or param:<file>",
        ),
        Entry::opt("pkeyopt", Value::Str, "Public key options as opt:value"),
        Entry::opt("sigopt", Value::Str, "Signature parameter in n:v form"),
        Entry::opt("vfyopt", Value::Str, "Verification parameter in n:v form"),
        Entry::flag("", "Any supported digest"),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file"),
        Entry::opt("outform", Value::PemDer, "Output format - DER or PEM"),
        Entry::flag("batch", "Do not ask anything during request generation"),
        Entry::flag("verbose", "Verbose output"),
        Entry::flag("quiet", "Terse output"),
        Entry::flag("noenc", "Don't encrypt private keys"),
        Entry::flag("nodes", "Don't encrypt private keys; deprecated"),
        Entry::flag("noout", "Do not output REQ"),
        Entry::flag("newhdr", "Output \"NEW\" in the header lines"),
        Entry::flag("modulus", "RSA modulus"),
        Entry::Section("Random state options"),
        Entry::opt(
            "rand",
            Value::Str,
            "Load the given file(s) into the random number generator",
        ),
        Entry::opt(
            "writerand",
            Value::OutFile,
            "Write random data to the specified file",
        ),
        Entry::Section("Provider options"),
        Entry::opt(
            "provider-path",
            Value::Str,
            "Provider load path (must be before 'provider' argument if required)",
        ),
        Entry::opt(
            "provider",
            Value::Str,
            "Provider to load (can be specified multiple times)",
        ),
        Entry::opt(
            "provparam",
            Value::Str,
            "Set a provider key-value parameter",
        ),
        Entry::opt(
            "propquery",
            Value::Str,
            "Property query used when fetching algorithms",
        ),
    ],
};
