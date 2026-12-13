//! `sess_id`: read a session file `s_client -sess_out` wrote and print it,
//! write it again, or write its server certificate (openssl-sess_id(1)).
//!
//! As the oracle orders them: the options, `-outform` checked as it is
//! read; the session, read from `-in` or stdin as PEM or DER; the session
//! ID context of `-context`; the output; then the `SSL-Session:` text with
//! `-text`, and the session (or with `-cert` its certificate) unless
//! `-noout`. The session form is `net/session.rs`'s; `-cert -text` prints
//! the certificate as `x509 -text` does.

use super::usage_error;
use crate::Io;
use crate::certtext::{self, CertOpt, DateFormat, TextOptions};
use crate::keys::file::{Access, Input, create_output, open_input};
use crate::net::session::{self, Session};
use crate::opts::{Entry, FileFormat, ParseError, Spec, Token, Value};
use crate::verification::now;

pub(super) const SPEC: Spec = Spec {
    command: "sess_id",
    usage: "[options]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::opt("context", Value::Str, "Set the session ID context"),
        Entry::Section("Input options"),
        Entry::opt("in", Value::Str, "Input file - default stdin"),
        Entry::opt(
            "inform",
            Value::PemDer,
            "Input format - default PEM (DER or PEM)",
        ),
        Entry::Section("Output options"),
        Entry::opt("out", Value::OutFile, "Output file - default stdout"),
        Entry::opt(
            "outform",
            Value::Format,
            "Output format - default PEM (PEM, DER or NSS)",
        ),
        Entry::flag("text", "Print ssl session id details"),
        Entry::flag("cert", "Output certificate "),
        Entry::flag("noout", "Don't output the encoded session info"),
    ],
};

/// What `-outform` writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Pem,
    Der,
    /// The session ID and master secret as a line of NSS's key log.
    Nss,
}

/// A `sess_id` command line.
#[derive(Default)]
struct Request<'a> {
    input: Option<&'a [u8]>,
    der: bool,
    out: Option<&'a [u8]>,
    form: Option<Form>,
    context: Option<&'a [u8]>,
    text: bool,
    cert: bool,
    noout: bool,
}

/// Runs `sess_id`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| convert(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<Request<'a>, u8> {
    let mut request = Request::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (name, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value.unwrap_or_default()),
            Ok(Token::Unlisted(name)) => {
                return Err(usage_error(
                    SPEC.command,
                    &SPEC,
                    &ParseError::Unknown(name.to_vec()),
                    io,
                ));
            }
            Err(error) => return Err(usage_error(SPEC.command, &SPEC, &error, io)),
        };
        match name {
            "in" => request.input = Some(value),
            "inform" => request.der = FileFormat::parse(value) == Ok(FileFormat::Der),
            "out" => request.out = Some(value),
            "outform" => {
                // The option takes any format name; the command then
                // takes only these three.
                request.form = Some(match FileFormat::parse(value) {
                    Ok(FileFormat::Pem) => Form::Pem,
                    Ok(FileFormat::Der) => Form::Der,
                    _ if value.eq_ignore_ascii_case(b"nss") => Form::Nss,
                    _ => {
                        say!(
                            io.stderr,
                            "sess_id: Bad format \"",
                            value,
                            "\"; must be one of:  pem der nss"
                        );
                        say!(io.stderr, "sess_id: Use -help for summary.");
                        return Err(1);
                    }
                });
            }
            "context" => request.context = Some(value),
            "text" => request.text = true,
            "cert" => request.cert = true,
            "noout" => request.noout = true,
            _ => {}
        }
    }
    if let Some(param) = parser.params().into_iter().next() {
        return Err(usage_error(
            SPEC.command,
            &SPEC,
            &ParseError::Extra(param.to_vec()),
            io,
        ));
    }
    Ok(request)
}

fn convert(request: &Request<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    let read = match open_input(request.input, io).map_err(|_| 1u8)? {
        Input::File(file) => session::read(file),
        Input::Stdin { .. } => session::read(&mut io.stdin),
    };
    let now = u64::try_from(now()).unwrap_or(0);
    let session = read.and_then(|bytes| {
        if request.der {
            Session::from_der(&bytes, now)
        } else {
            Session::from_pem(&bytes, now)
        }
    });
    let Some(mut session) = session else {
        say!(io.stderr, "unable to load SSL_SESSION");
        return Err(1);
    };
    if let Some(context) = request.context
        && !session.set_context(context)
    {
        say!(io.stderr, "Context too long");
        return Err(1);
    }
    let mut file = create_output(request.out, Access::Private, None, io).map_err(|_| 1u8)?;
    let form = request.form.unwrap_or(Form::Pem);
    let mut pieces = Vec::new();
    if request.text {
        pieces.push(session.text());
        if request.cert {
            pieces.push(zeroize::Zeroizing::new(match session.peer() {
                Some(peer) => certtext::certificate(
                    peer,
                    &TextOptions {
                        names: oxi_ssl::x509::name::NameOptions::new().flags(),
                        dates: DateFormat::Rfc822,
                        certopt: CertOpt::default(),
                        aux: None,
                        keys: true,
                    },
                ),
                None => b"No certificate present\n".to_vec(),
            }));
        }
    }
    let mut code = 0;
    if !request.noout {
        match (request.cert, session.peer(), form) {
            (true, None, _) => {}
            (true, Some(_), Form::Nss) => {
                say!(io.stderr, "bad output format specified for outfile");
                code = 1;
            }
            (true, Some(peer), Form::Pem) => {
                pieces.push(zeroize::Zeroizing::new(peer.to_pem().into_bytes()));
            }
            (true, Some(peer), Form::Der) => {
                pieces.push(zeroize::Zeroizing::new(peer.to_der().to_vec()));
            }
            (false, _, Form::Pem) => {
                pieces.push(zeroize::Zeroizing::new(
                    std::mem::take(&mut *session.to_pem()).into_bytes(),
                ));
            }
            (false, _, Form::Der) => pieces.push(session.to_der()),
            (false, _, Form::Nss) => pieces.push(session.nss()),
        }
    }
    for piece in &pieces {
        if let Err(error) = file.write_all(piece, io.stdout) {
            return Ok(file.failed("sess_id", &error, io.stderr));
        }
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use crate::commands::testing::run;

    #[test]
    fn options_are_refused_as_the_oracle_refuses_them() {
        let (code, _, err) = run(&["sess_id", "-outform", "p12"], b"");
        assert_eq!(
            (code, err.as_str()),
            (
                1,
                "sess_id: Bad format \"p12\"; must be one of:  pem der nss\n\
                 sess_id: Use -help for summary.\n"
            )
        );
        let (code, _, err) = run(&["sess_id"], b"not a session");
        assert_eq!((code, err.as_str()), (1, "unable to load SSL_SESSION\n"));
    }

    #[test]
    fn a_session_past_a_mebibyte_is_not_loaded() {
        let saved = crate::net::session::tests::PSK12_TICKET.as_bytes();
        let (code, out, _) = run(&["sess_id", "-noout", "-text"], saved);
        assert_eq!(code, 0);
        assert!(out.starts_with("SSL-Session:\n"), "{out}");
        let mut long = saved.to_vec();
        long.resize((1 << 20) + 1, b'\n');
        let (code, _, err) = run(&["sess_id", "-noout", "-text"], &long);
        assert_eq!((code, err.as_str()), (1, "unable to load SSL_SESSION\n"));
    }

    /// `-out` makes a file readable by its owner alone: it holds the
    /// master secret.
    #[cfg(unix)]
    #[test]
    fn the_output_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("oxi-ssl-sess-id-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("session.pem");
        let _ = std::fs::remove_file(&out);
        let saved = crate::net::session::tests::PSK12_TICKET.as_bytes();
        let (code, _, err) = run(
            &["sess_id", "-out", out.to_str().unwrap_or_default()],
            saved,
        );
        assert_eq!(code, 0, "{err}");
        let mode = std::fs::metadata(&out).map(|meta| meta.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
