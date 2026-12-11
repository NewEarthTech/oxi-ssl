//! `ciphers`: the TLS cipher suites a cipher string names, in preference
//! order (openssl-ciphers(1)).
//!
//! The list is the TLS 1.3 suites of `-ciphersuites`, then the TLS 1.2
//! suites the cipher string leaves, worked out as openssl-ciphers(1)
//! describes it (see `CipherList`), over the TLS 1.2 suites oxi-ssl-tls
//! runs (`table`). Three rules set oxi-ssl apart:
//! - the suites are oxi-ssl's: no ARIA, Camellia, DSS, anonymous, SRP or
//!   NULL suite, so an alias for those selects nothing;
//! - ChaCha20-Poly1305 comes first: before the other suites in the order
//!   aliases add them, and first of the default TLS 1.3 suites, as the TLS
//!   library prefers it, since without AES-NI, which would need `unsafe`,
//!   it outruns AES-GCM (ADR 0011);
//! - oxi-ssl has no security levels: `@SECLEVEL=n` is read and changes
//!   nothing, and `-s` keeps every suite the TLS library runs for the
//!   protocol asked, the PSK suites with `-psk`.
//!
//! The provider options are read as ADR 0012 places them: with the
//! default provider unloaded (`-provider base` alone) or a `-propquery`
//! that names no property of it, the list fails as the oracle's does.

mod table;

use oxi_ssl::tls::{AeadAlgorithm, CipherSuite, Tls12CipherSuite};

use self::table::{Kx, ROWS, Row, alias, describe};
use super::params::Providers;
use super::usage_error;
use crate::Io;
use crate::keys::codec::KeyCodecs;
use crate::opts::{Entry, ParseError, Spec, Token, Value};

pub(super) const SPEC: Spec = Spec {
    command: "ciphers",
    usage: "[options] [cipher]",
    entries: &[
        Entry::Section("General options"),
        Entry::flag("help", "Display this summary"),
        Entry::Section("Output options"),
        Entry::flag("v", "Verbose listing of the SSL/TLS ciphers"),
        Entry::flag("V", "Even more verbose"),
        Entry::flag("stdname", "Show standard cipher names"),
        Entry::opt(
            "convert",
            Value::Str,
            "Convert standard name into OpenSSL name",
        ),
        Entry::Section("Cipher specification options"),
        Entry::flag("s", "Only supported ciphers"),
        Entry::flag("tls1", "Ciphers compatible with TLS1"),
        Entry::flag("tls1_1", "Ciphers compatible with TLS1.1"),
        Entry::flag("tls1_2", "Ciphers compatible with TLS1.2"),
        Entry::flag("tls1_3", "Ciphers compatible with TLS1.3"),
        Entry::flag("psk", "Include ciphersuites requiring PSK"),
        Entry::flag("srp", "(deprecated) Include ciphersuites requiring SRP"),
        Entry::opt(
            "ciphersuites",
            Value::Str,
            "Configure the TLSv1.3 ciphersuites to use",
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
        Entry::Param("cipher", "Cipher string to decode (optional)"),
    ],
};

/// The protocol `-tls1` to `-tls1_3` ask about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Tls1,
    Tls11,
    Tls12,
    Tls13,
}

/// How each suite prints, from the least to the most.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Verbosity {
    /// Names joined by colons.
    #[default]
    Names,
    /// `-v`: a line each with its description.
    Lines,
    /// `-V`: the line after the code point.
    Codes,
}

/// A `ciphers` command line, read before any work is done.
#[derive(Debug, Default)]
struct CiphersRequest<'a> {
    verbosity: Verbosity,
    stdname: bool,
    convert: Option<&'a [u8]>,
    supported: bool,
    protocol: Option<Protocol>,
    psk: bool,
    ciphersuites: Option<&'a [u8]>,
    cipher: Option<&'a [u8]>,
    providers: Providers,
}

/// The default TLS 1.3 suites, the TLS library's: ChaCha20-Poly1305
/// first, where OpenSSL puts AES-256-GCM.
const TLS13_DEFAULT: [CipherSuite; 3] = [
    CipherSuite::ChaCha20Poly1305Sha256,
    CipherSuite::Aes256GcmSha384,
    CipherSuite::Aes128GcmSha256,
];

/// The cipher string `DEFAULT` names (openssl-ciphers(1)).
const DEFAULT: &str = "ALL:!COMPLEMENTOFDEFAULT:!eNULL";

/// Runs `ciphers`.
pub fn run(args: &[Vec<u8>], io: &mut Io<'_>) -> u8 {
    match parse(args, io).and_then(|request| ciphers(&request, io)) {
        Ok(code) | Err(code) => code,
    }
}

fn fail(error: &ParseError, io: &mut Io<'_>) -> u8 {
    usage_error("ciphers", &SPEC, error, io)
}

fn parse<'a>(args: &'a [Vec<u8>], io: &mut Io<'_>) -> Result<CiphersRequest<'a>, u8> {
    let mut request = CiphersRequest::default();
    let mut codecs = KeyCodecs::default();
    let mut parser = SPEC.parser(args);
    for token in parser.by_ref() {
        let (opt, value) = match token {
            Ok(Token::Opt(opt, value)) => (opt.name, value),
            Ok(Token::Unlisted(name)) => return Err(fail(&ParseError::Unknown(name.to_vec()), io)),
            Err(error) => return Err(fail(&error, io)),
        };
        let value = value.unwrap_or_default();
        match opt {
            "v" => request.verbosity = request.verbosity.max(Verbosity::Lines),
            "V" => request.verbosity = Verbosity::Codes,
            "stdname" => request.stdname = true,
            "convert" => request.convert = Some(value),
            "s" => request.supported = true,
            "tls1" => request.protocol = Some(Protocol::Tls1),
            "tls1_1" => request.protocol = Some(Protocol::Tls11),
            "tls1_2" => request.protocol = Some(Protocol::Tls12),
            "tls1_3" => request.protocol = Some(Protocol::Tls13),
            "psk" => request.psk = true,
            "ciphersuites" => request.ciphersuites = Some(value),
            "provider" => request.providers.load("ciphers", value, io)?,
            "propquery" => request.providers.query(value),
            "provparam" => {
                if let Err(line) = codecs.provparam(value) {
                    say!(io.stderr, "ciphers: ", line);
                    return Err(1);
                }
            }
            _ => {}
        }
    }
    let params = parser.params();
    match params.as_slice() {
        [] => {}
        [cipher] => request.cipher = Some(cipher),
        [first, ..] => return Err(fail(&ParseError::Extra(first.to_vec()), io)),
    }
    Ok(request)
}

fn ciphers(request: &CiphersRequest<'_>, io: &mut Io<'_>) -> Result<u8, u8> {
    if let Some(name) = request.convert {
        let found = std::str::from_utf8(name).ok().and_then(convert);
        say!(
            io.stdout,
            "OpenSSL cipher name: ",
            found.unwrap_or("(NONE)")
        );
        return Ok(0);
    }
    // The oracle's TLS context fetches HMAC under the providers given, and
    // fails, saying nothing but its error stack, when it cannot.
    if !request.providers.fetch() {
        return Err(1);
    }
    let tls13 = match request.ciphersuites {
        None => TLS13_DEFAULT.to_vec(),
        Some(text) => match tls13_suites(text) {
            Some(suites) => suites,
            None => {
                say!(io.stderr, "Error setting TLSv1.3 ciphersuites");
                return Err(1);
            }
        },
    };
    let text = request
        .cipher
        .map_or(Some(DEFAULT), |cipher| std::str::from_utf8(cipher).ok());
    let tls12 = match text.and_then(CipherList::evaluate) {
        Some(rows) if !rows.is_empty() => rows,
        _ => {
            say!(io.stderr, "Error in cipher list");
            return Err(1);
        }
    };
    let (tls13, tls12) = if request.supported {
        supported(request, tls13, tls12)
    } else {
        (tls13, tls12)
    };
    let verbose = request.verbosity != Verbosity::Names || request.stdname;
    let mut out = String::new();
    if verbose {
        for suite in &tls13 {
            let enc = match suite.aead() {
                AeadAlgorithm::Aes128Gcm => "AESGCM(128)",
                AeadAlgorithm::Aes256Gcm => "AESGCM(256)",
                AeadAlgorithm::ChaCha20Poly1305 => "CHACHA20/POLY1305(256)",
                AeadAlgorithm::Aes128Ccm => "AESCCM(128)",
                _ => "AESCCM8(128)",
            };
            let line = describe("TLSv1.3", "any", "any", enc, "AEAD");
            out.push_str(&line_for(
                request,
                suite.code(),
                suite.name(),
                suite.name(),
                &line,
            ));
        }
        for row in &tls12 {
            let Some(suite) = row.suite() else { continue };
            out.push_str(&line_for(
                request,
                suite.code(),
                suite.name(),
                row.name,
                &row.description(),
            ));
        }
    } else {
        let names: Vec<&str> = tls13
            .iter()
            .map(|suite| suite.name())
            .chain(tls12.iter().map(|row| row.name))
            .collect();
        out.push_str(&names.join(":"));
        out.push('\n');
    }
    let _ = io.stdout.write_all(out.as_bytes());
    Ok(0)
}

/// One `-v` line: with `-V` the code point first, with `-stdname` the
/// standard name, then the OpenSSL name and the description.
fn line_for(
    request: &CiphersRequest<'_>,
    code: u16,
    standard: &str,
    name: &str,
    description: &str,
) -> String {
    let mut line = String::new();
    if request.verbosity == Verbosity::Codes {
        let [high, low] = code.to_be_bytes();
        line.push_str(&format!("          0x{high:02X},0x{low:02X} - "));
    }
    if request.stdname {
        line.push_str(&format!("{standard:<45} - "));
    }
    line.push_str(&format!("{name:<30} {description}\n"));
    line
}

/// `-s`: the suites the TLS library would offer for the protocol asked,
/// TLS 1.2 and 1.3 by default; the PSK suites only with `-psk`. oxi-ssl
/// has no TLS 1.0 or 1.1, and no security levels.
fn supported(
    request: &CiphersRequest<'_>,
    tls13: Vec<CipherSuite>,
    tls12: Vec<&'static Row>,
) -> (Vec<CipherSuite>, Vec<&'static Row>) {
    let (keep13, keep12) = match request.protocol {
        None => (true, true),
        Some(Protocol::Tls13) => (true, false),
        Some(Protocol::Tls12) => (false, true),
        Some(Protocol::Tls1 | Protocol::Tls11) => (false, false),
    };
    let tls13 = if keep13 { tls13 } else { Vec::new() };
    let tls12 = tls12
        .into_iter()
        .filter(|row| keep12 && (request.psk || !is_psk(row)))
        .collect();
    (tls13, tls12)
}

fn is_psk(row: &Row) -> bool {
    matches!(row.kx, Kx::Psk | Kx::EcdhePsk | Kx::DhePsk | Kx::RsaPsk)
}

/// `-ciphersuites`: TLS 1.3 suite names split at colons, in any case,
/// each once; a name oxi-ssl does not know is passed over. `None` when the
/// text names some suite but none oxi-ssl knows; the empty text names no
/// suite.
fn tls13_suites(text: &[u8]) -> Option<Vec<CipherSuite>> {
    let text = std::str::from_utf8(text).ok()?;
    let words: Vec<&str> = text.split(':').filter(|word| !word.is_empty()).collect();
    let mut suites = Vec::new();
    for word in &words {
        let found = CipherSuite::ALL
            .iter()
            .copied()
            .find(|suite| suite.name().eq_ignore_ascii_case(word));
        if let Some(suite) = found
            && !suites.contains(&suite)
        {
            suites.push(suite);
        }
    }
    (words.is_empty() || !suites.is_empty()).then_some(suites)
}

/// `-convert`: the OpenSSL name of the suite with this standard name, in
/// any case.
fn convert(name: &str) -> Option<&'static str> {
    if let Some(suite) = CipherSuite::ALL
        .iter()
        .find(|suite| suite.name().eq_ignore_ascii_case(name))
    {
        return Some(suite.name());
    }
    Tls12CipherSuite::ALL
        .iter()
        .find(|suite| suite.name().eq_ignore_ascii_case(name))
        .map(|suite| suite.openssl_name())
}

/// A cipher list being worked out, as openssl-ciphers(1) describes it: an
/// ordered list of every suite, each active or not. Adding a suite makes
/// it active and moves it to the end; `-` makes it inactive and moves it
/// to the front, keeping the order of those it moves; `+` moves active
/// suites to the end; `!` takes suites out for good. The list starts in
/// the base order, OpenSSL's with ChaCha20-Poly1305 first.
struct CipherList {
    /// Indices into [`ROWS`], each with whether it is active.
    list: Vec<(usize, bool)>,
}

impl CipherList {
    fn new() -> Self {
        let mut list: Vec<(usize, bool)> = (0..ROWS.len()).map(|index| (index, false)).collect();
        list.sort_by_key(|&(index, _)| ROWS[index].enc != table::Enc::ChaCha20);
        Self { list }
    }

    /// The active suites `text` leaves, in order; `None` for an `@` word
    /// the oracle refuses.
    fn evaluate(text: &str) -> Option<Vec<&'static Row>> {
        let mut list = Self::new();
        let rest = match text.get(..7) {
            Some(head) if head.eq_ignore_ascii_case("DEFAULT") => {
                list.apply(DEFAULT)?;
                &text[7..]
            }
            _ => text,
        };
        list.apply(rest)?;
        Some(
            list.list
                .iter()
                .filter(|&&(_, active)| active)
                .map(|&(index, _)| &ROWS[index])
                .collect(),
        )
    }

    fn apply(&mut self, text: &str) -> Option<()> {
        for word in text
            .split([':', ',', ' ', ';'])
            .filter(|word| !word.is_empty())
        {
            if let Some(special) = word.strip_prefix('@') {
                self.special(special)?;
                continue;
            }
            let (op, name) = match word.as_bytes()[0] {
                op @ (b'!' | b'-' | b'+') => (op, &word[1..]),
                _ => (0, word),
            };
            let selected = select(name);
            match op {
                b'!' => self.list.retain(|(index, _)| !selected[*index]),
                b'-' => self.delete(&selected),
                b'+' => self.move_to_end(&|index| selected[index]),
                _ => self.add(&selected),
            }
        }
        Some(())
    }

    /// `@STRENGTH` sorts the active suites by key length, longest first,
    /// keeping their order otherwise; `@SECLEVEL=n`, n a digit, changes
    /// nothing. Any other `@` word is refused.
    fn special(&mut self, word: &str) -> Option<()> {
        if word.eq_ignore_ascii_case("STRENGTH") {
            for strength in [256, 128, 64] {
                self.move_to_end(&|index| ROWS[index].strength() == strength);
            }
            return Some(());
        }
        let level = word
            .get(..9)
            .filter(|head| head.eq_ignore_ascii_case("SECLEVEL="))?;
        let digits = &word[level.len()..];
        (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())).then_some(())
    }

    fn add(&mut self, selected: &[bool]) {
        let mut moved = Vec::new();
        self.list.retain(|&(index, active)| {
            let take = !active && selected[index];
            if take {
                moved.push((index, true));
            }
            !take
        });
        self.list.extend(moved);
    }

    fn delete(&mut self, selected: &[bool]) {
        let mut moved = Vec::new();
        self.list.retain(|&(index, active)| {
            let take = active && selected[index];
            if take {
                moved.push((index, false));
            }
            !take
        });
        moved.append(&mut self.list);
        self.list = moved;
    }

    fn move_to_end(&mut self, selected: &dyn Fn(usize) -> bool) {
        let mut moved = Vec::new();
        self.list.retain(|&(index, active)| {
            let take = active && selected(index);
            if take {
                moved.push((index, true));
            }
            !take
        });
        self.list.extend(moved);
    }
}

/// The rows a cipher string's word names, by index into [`ROWS`]: the
/// suites every `+`-joined part names, each an alias or a suite by its
/// OpenSSL or standard name, in any case.
fn select(word: &str) -> Vec<bool> {
    let mut selected = vec![true; ROWS.len()];
    for part in word.split('+') {
        let named = ROWS.iter().position(|row| {
            row.name.eq_ignore_ascii_case(part)
                || row
                    .suite()
                    .is_some_and(|suite| suite.name().eq_ignore_ascii_case(part))
        });
        for (index, row) in ROWS.iter().enumerate() {
            let matches = match named {
                Some(named) => named == index,
                None => alias(part, row),
            };
            selected[index] &= matches;
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::CipherList;
    use crate::commands::testing::run;

    fn names(text: &str) -> Vec<&'static str> {
        CipherList::evaluate(text)
            .unwrap_or_default()
            .iter()
            .map(|row| row.name)
            .collect()
    }

    #[test]
    fn operators_follow_the_oracle() {
        assert_eq!(
            names("AES128-SHA:AES256-SHA:-AES128-SHA:AES128-SHA"),
            ["AES256-SHA", "AES128-SHA"]
        );
        assert_eq!(
            names("AES128-SHA:AES256-SHA:!AES128-SHA:AES128-SHA"),
            ["AES256-SHA"]
        );
        assert_eq!(
            names("AES128-SHA:AES256-SHA:+AES128-SHA"),
            ["AES256-SHA", "AES128-SHA"]
        );
        assert_eq!(names("BOGUS:aes128-sha"), ["AES128-SHA"]);
        assert_eq!(
            names("kRSA+AESGCM"),
            ["AES256-GCM-SHA384", "AES128-GCM-SHA256"]
        );
        assert_eq!(names("AES256-SHA:DEFAULT"), ["AES256-SHA"]);
        assert_eq!(names("kRSA+BOGUS:AES128-SHA"), ["AES128-SHA"]);
        assert_eq!(
            names("AES128-SHA:AES256-SHA:AES128-SHA"),
            ["AES128-SHA", "AES256-SHA"]
        );
        assert_eq!(names("DEFAULT:AESCCM").len(), 53);
        assert!(CipherList::evaluate("kRSA:@SECLEVEL=x").is_none());
        assert!(CipherList::evaluate("kRSA:@BOGUS").is_none());
    }

    #[test]
    fn chacha_comes_first_where_aliases_add() {
        let default = names("DEFAULT");
        assert_eq!(default.first(), Some(&"ECDHE-ECDSA-CHACHA20-POLY1305"));
        assert_eq!(default.len(), 53);
        assert_eq!(
            names("kRSA+SHA256:@STRENGTH"),
            ["AES256-SHA256", "AES128-SHA256"]
        );
    }

    #[test]
    fn strength_puts_the_short_tags_last_and_deleting_moves_to_the_front() {
        assert_eq!(
            names("kRSA+AESCCM:@STRENGTH"),
            ["AES256-CCM", "AES128-CCM", "AES256-CCM8", "AES128-CCM8"]
        );
        // A suite taken out goes to the front of the list, so adding a
        // group puts it before the rest of the group.
        assert_eq!(
            names("AES256-SHA:-AES256-SHA:kRSA+CBC"),
            ["AES256-SHA", "AES256-SHA256", "AES128-SHA256", "AES128-SHA"]
        );
    }

    #[test]
    fn the_default_tls13_suites_put_chacha_first() {
        assert_eq!(
            run(&["ciphers", "-s", "-tls1_3"], b"").1,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256\n"
        );
    }

    #[test]
    fn an_empty_list_is_an_error() {
        let (code, out, err) = run(&["ciphers", "!ALL"], b"");
        assert_eq!(
            (code, out.as_str(), err.as_str()),
            (1, "", "Error in cipher list\n")
        );
    }
}
