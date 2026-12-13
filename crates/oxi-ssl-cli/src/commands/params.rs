//! Algorithm parameters given as text, `name:value`, as `mac -macopt` and
//! `kdf -kdfopt` take them (OSSL_PARAM_allocate_from_text(3)).
//!
//! Each algorithm lists the parameters it takes and their kinds. A name
//! that starts with `hex` names the parameter after it, with the value in
//! hexadecimal. Names are case-sensitive. A value is read by its
//! parameter's kind:
//! - octets: the bytes as given, or after `hex` two hex digits a byte with
//!   no separators;
//! - text (a digest, cipher or mode name): the bytes as given; `hex`
//!   before it is an error;
//! - a number: decimal digits, or hex digits after `0x` or `0X` or after a
//!   `hex` name, read up to the first other character, as the oracle reads
//!   `16x` as 16. A space first, `+`, or no digit at all is an error, and
//!   so is a number too wide for the parameter; `-` is an error for an
//!   unsigned parameter, and a signed one reads -1 as 0, as the oracle
//!   does.
//!
//! A name the algorithm does not list gives `Parameter unknown 'TEXT'`; a
//! value that does not read gives `Parameter error 'TEXT'`, both with the
//! text as given.

use zeroize::Zeroizing;

use crate::keys::file::read_secret_capped;
use crate::opts;
use crate::stream::Stdin;

/// How a parameter's value is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Bytes: a key, a salt, an IV.
    Octets,
    /// A name: a digest, a cipher, a mode.
    Text,
    /// An unsigned number of this many bits.
    Unsigned(u32),
    /// A signed number of this many bits.
    Signed(u32),
}

/// A parameter an algorithm takes.
pub type Settable = (&'static str, Kind);

/// A parameter's value, read by its kind.
#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    /// Bytes, wiped when dropped: they may be a key or a password.
    Octets(Zeroizing<Vec<u8>>),
    /// A name, as given.
    Text(Vec<u8>),
    /// A number.
    Number(i128),
}

/// One parameter read from text.
#[derive(Debug, PartialEq, Eq)]
pub struct Param {
    /// The name the algorithm lists.
    pub name: &'static str,
    /// The value.
    pub value: Value,
}

/// Why `name:value` gave no parameter. The line names the text as given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    /// The algorithm takes no parameter of that name.
    Unknown,
    /// The value does not read as the parameter's kind.
    Malformed,
}

impl TextError {
    /// The oracle's line for this error about `text`.
    pub fn line(self, text: &[u8]) -> Vec<u8> {
        let head: &[u8] = match self {
            Self::Unknown => b"Parameter unknown '",
            Self::Malformed => b"Parameter error '",
        };
        [head, text, b"'"].concat()
    }
}

/// Reads `text`, `name:value`, as one of the parameters in `settable`.
///
/// # Errors
///
/// [`TextError::Malformed`] for text with no `:`, or a value that does not
/// read as its parameter's kind; [`TextError::Unknown`] for a name
/// `settable` does not list.
pub fn from_text(text: &[u8], settable: &[Settable]) -> Result<Param, TextError> {
    let colon = text
        .iter()
        .position(|&byte| byte == b':')
        .ok_or(TextError::Malformed)?;
    let (name, value) = (&text[..colon], &text[colon + 1..]);
    let (hex, name) = match name.strip_prefix(b"hex") {
        Some(rest) => (true, rest),
        None => (false, name),
    };
    let &(name, kind) = settable
        .iter()
        .find(|(known, _)| known.as_bytes() == name)
        .ok_or(TextError::Unknown)?;
    let value = match kind {
        Kind::Octets if hex => Value::Octets(decode_hex(value).ok_or(TextError::Malformed)?),
        Kind::Octets => Value::Octets(Zeroizing::new(value.to_vec())),
        Kind::Text if hex => return Err(TextError::Malformed),
        Kind::Text => Value::Text(value.to_vec()),
        Kind::Unsigned(bits) => Value::Number(
            number(value, hex, bits)
                .map(i128::from)
                .ok_or(TextError::Malformed)?,
        ),
        Kind::Signed(bits) => {
            let (negative, digits) = match value.strip_prefix(b"-") {
                Some(rest) => (true, rest),
                None => (false, value),
            };
            let magnitude = i128::from(number(digits, hex, bits).ok_or(TextError::Malformed)?);
            let value = if negative { -magnitude } else { magnitude };
            let half = 1i128 << (bits - 1);
            if !(-half..half).contains(&value) {
                return Err(TextError::Malformed);
            }
            // The oracle reads -1, however it is written, as 0: `use-l:-1`
            // turns [L] off and `xof:-1` asks for no XOF.
            Value::Number(if value == -1 { 0 } else { value })
        }
    };
    Ok(Param { name, value })
}

/// A number as the oracle reads one: hex after `0x` or a `hex` name,
/// else decimal, up to the first character that is not a digit, within
/// `bits` bits.
fn number(value: &[u8], hex: bool, bits: u32) -> Option<u64> {
    let (radix, digits) = match value
        .strip_prefix(b"0x")
        .or_else(|| value.strip_prefix(b"0X"))
    {
        Some(rest) if !hex => (16, rest),
        _ if hex => (16, value),
        _ => (10, value),
    };
    let run = digits
        .iter()
        .take_while(|&&byte| char::from(byte).is_digit(radix))
        .count();
    if run == 0 {
        return None;
    }
    let text = std::str::from_utf8(&digits[..run]).ok()?;
    let number = u64::from_str_radix(text, radix).ok()?;
    (bits >= 64 || number >> bits == 0).then_some(number)
}

/// Two hex digits a byte, with no separators; `None` for anything else.
pub fn decode_hex(text: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for pair in text.chunks(2) {
        let digit = |byte: u8| char::from(byte).to_digit(16);
        out.push(u8::try_from(digit(pair[0])? << 4 | digit(pair[1])?).ok()?);
    }
    Some(out)
}

/// The parameter options of a command line, in order: each `-macopt` or
/// `-kdfopt` as given, and `-cipher`, `-digest` and `-mac` as `name:value`
/// where their first occurrence stands, with their last value, as the
/// oracle lists them.
#[derive(Debug, Default)]
pub struct Options<'a> {
    entries: Vec<Option<&'a [u8]>>,
    named: Vec<(&'static str, &'a [u8])>,
}

impl<'a> Options<'a> {
    /// A `-macopt` or `-kdfopt`.
    pub fn text(&mut self, text: &'a [u8]) {
        self.entries.push(Some(text));
    }

    /// An option that sets the parameter `name`.
    pub fn named(&mut self, name: &'static str, value: &'a [u8]) {
        match self.named.iter_mut().find(|(known, _)| *known == name) {
            Some(entry) => entry.1 = value,
            None => {
                self.named.push((name, value));
                self.entries.push(None);
            }
        }
    }

    /// The parameter texts in order, the key sources among the options
    /// turned first when `sources` is set (see [`key_sources`]).
    ///
    /// # Errors
    ///
    /// The line that says why a key source gave no key.
    pub fn texts(
        &self,
        sources: bool,
        stdin: &mut Stdin<'_>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, Vec<u8>> {
        let given: Vec<&[u8]> = self.entries.iter().filter_map(|entry| *entry).collect();
        let mut turned = if sources {
            key_sources(&given, stdin)?
        } else {
            given
                .iter()
                .map(|text| Zeroizing::new(text.to_vec()))
                .collect()
        }
        .into_iter();
        let mut named = self.named.iter();
        Ok(self
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Some(_) => turned.next(),
                None => named
                    .next()
                    .map(|(name, value)| Zeroizing::new([name.as_bytes(), b":", value].concat())),
            })
            .collect())
    }
}

/// The parameters `options` give, in order, after the key sources:
/// `keyfile:`, `keyenv:`, `keyenvhex:` and `keystdin` become `hexkey:` or
/// `key:` (openssl-mac(1)). The oracle turns them all before it reads any
/// other parameter, so their errors come first.
///
/// # Errors
///
/// The line that says why a key source gave no key.
pub fn key_sources(
    options: &[&[u8]],
    stdin: &mut Stdin<'_>,
) -> Result<Vec<Zeroizing<Vec<u8>>>, Vec<u8>> {
    options
        .iter()
        .map(|&option| {
            if option == b"keystdin" {
                let key = read_key_line(stdin)?;
                return Ok(Zeroizing::new([b"key:".as_slice(), &key].concat()));
            }
            if let Some(path) = option.strip_prefix(b"keyfile:") {
                let key = key_file(path)?;
                let mut text = Zeroizing::new(Vec::with_capacity(7 + key.len() * 2));
                text.extend_from_slice(b"hexkey:");
                for &byte in key.iter() {
                    text.extend_from_slice(&super::hex_pair(byte));
                }
                return Ok(text);
            }
            for (prefix, name) in [
                (b"keyenv:".as_slice(), b"key:".as_slice()),
                (b"keyenvhex:", b"hexkey:"),
            ] {
                if let Some(var) = option.strip_prefix(prefix) {
                    let value = env(var)?;
                    return Ok(Zeroizing::new([name, &value].concat()));
                }
            }
            Ok(Zeroizing::new(option.to_vec()))
        })
        .collect()
}

/// The most bytes `keystdin` reads for the key, its newline included.
const KEY_LINE_MAX: usize = 2046;

/// `keystdin`: one line of stdin, which a NUL also ends, without its
/// newline. The rest of stdin stays for the data.
fn read_key_line(stdin: &mut Stdin<'_>) -> Result<Zeroizing<Vec<u8>>, Vec<u8>> {
    let mut line = stdin
        .read_line(KEY_LINE_MAX)
        .ok()
        .flatten()
        .unwrap_or_default();
    if let Some(nul) = line.iter().position(|&byte| byte == 0) {
        line.truncate(nul);
    }
    if line.is_empty() {
        return Err(b"Error reading from (null)".to_vec());
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.is_empty() {
        return Err(b"Empty key".to_vec());
    }
    Ok(line)
}

/// The value of the environment variable `name`.
fn env(name: &[u8]) -> Result<Zeroizing<Vec<u8>>, Vec<u8>> {
    if name.is_empty() {
        return Err(b"Empty environment variable name".to_vec());
    }
    match std::env::var_os(opts::os_str(name)) {
        Some(value) => Ok(Zeroizing::new(value.into_encoded_bytes())),
        None => Err([b"No environment variable ", name].concat()),
    }
}

/// The longest key file the oracle reads, as 4.1.1 does: a longer one,
/// `/dev/zero` included, is refused, `File F is too long`.
pub const KEY_FILE_MAX: u64 = 2048;

/// `keyfile:path`: the whole file is the key, of at most [`KEY_FILE_MAX`]
/// bytes.
fn key_file(path: &[u8]) -> Result<Zeroizing<Vec<u8>>, Vec<u8>> {
    if path.is_empty() {
        return Err(b"Empty key file name".to_vec());
    }
    let file =
        std::fs::File::open(opts::path(path)).map_err(|_| [b"Can't open file ", path].concat())?;
    let len = file.metadata().map_or(0, |meta| meta.len());
    let key = read_secret_capped(file, len, KEY_FILE_MAX).map_err(|error| {
        if error.kind() == std::io::ErrorKind::FileTooLarge {
            [b"File ", path, b" is too long"].concat()
        } else {
            [b"Can't read file ", path].concat()
        }
    })?;
    if key.is_empty() {
        return Err([b"File ", path, b" is empty"].concat());
    }
    Ok(key)
}

/// The provider options' entries, which the oracle lists in this order
/// under each command's `Provider options` section.
pub const PROVIDER_PATH: opts::Entry = opts::Entry::opt(
    "provider-path",
    opts::Value::Str,
    "Provider load path (must be before 'provider' argument if required)",
);
pub const PROVIDER: opts::Entry = opts::Entry::opt(
    "provider",
    opts::Value::Str,
    "Provider to load (can be specified multiple times)",
);
pub const PROVPARAM: opts::Entry = opts::Entry::opt(
    "provparam",
    opts::Value::Str,
    "Set a provider key-value parameter",
);
pub const PROPQUERY: opts::Entry = opts::Entry::opt(
    "propquery",
    opts::Value::Str,
    "Property query used when fetching algorithms",
);

/// The providers `-provider` loads and the `-propquery` an algorithm is
/// fetched under. oxi-ssl is the default provider; `base` only encodes and
/// decodes, so naming it alone leaves no algorithm to fetch, as in the
/// oracle, where a `-provider` stops the default one from loading.
#[derive(Debug, Default)]
pub struct Providers {
    named: Vec<bool>,
    query: Option<Vec<u8>>,
}

impl Providers {
    /// `-provider NAME`: `default` or `base`; any other cannot load, and
    /// still keeps the default provider from loading, so a command that
    /// writes `-writerand` as it stops has no generator to write from.
    ///
    /// # Errors
    ///
    /// The exit code, once the oracle's lines are said.
    pub fn load(&mut self, command: &str, name: &[u8], io: &mut crate::Io<'_>) -> Result<(), u8> {
        self.named.push(name == b"default");
        if name == b"default" || name == b"base" {
            return Ok(());
        }
        say!(io.stderr, command, ": unable to load provider ", name);
        say!(
            io.stderr,
            "Hint: use -provider-path option or OPENSSL_MODULES environment variable."
        );
        Err(1)
    }

    /// `-propquery QUERY`.
    pub fn query(&mut self, query: &[u8]) {
        self.query = Some(query.to_vec());
    }

    /// Whether the default provider is loaded: no `-provider`, or
    /// `-provider default` among them.
    pub fn has_default(&self) -> bool {
        self.named.is_empty() || self.named.contains(&true)
    }

    /// Whether an algorithm of the default provider can be fetched: the
    /// default provider is loaded, and the query, if any, matches its
    /// algorithms' properties ([`ALGORITHMS`]).
    pub fn fetch(&self) -> bool {
        (self.named.is_empty() || self.named.contains(&true)) && self.query_matches()
    }

    /// Whether the query, if any, matches the properties of the default
    /// provider's algorithms, whichever providers are loaded.
    pub fn query_matches(&self) -> bool {
        self.query.as_deref().is_none_or(matches_default)
    }

    /// Whether the store and its decoders, which read key, certificate,
    /// CRL and parameter files, can be fetched: the query, if any, matches
    /// their properties ([`CODECS`]). `-provider base` changes nothing,
    /// as the base provider has them too.
    pub fn decode(&self) -> bool {
        self.query
            .as_deref()
            .is_none_or(|query| matches(query, CODECS))
    }

    /// Key codecs that read key files under the query, as
    /// [`KeyCodecs::propquery`](crate::keys::codec::KeyCodecs::propquery)
    /// applies it, and the providers, as
    /// [`KeyCodecs::providers`](crate::keys::codec::KeyCodecs::providers)
    /// applies them.
    pub fn codecs(&self) -> crate::keys::codec::KeyCodecs {
        let mut codecs = crate::keys::codec::KeyCodecs::default();
        if let Some(query) = &self.query {
            codecs.propquery(query);
        }
        codecs.providers(self);
        codecs
    }

    /// Whether the store opens the certificate or CRL file `name`, holding
    /// `what`: under a query that matches no decoder it does not, and the
    /// oracle's message says so with no reason.
    ///
    /// # Errors
    ///
    /// The exit code, 1, once the message is said.
    pub fn store_opens(
        &self,
        name: &[u8],
        what: &str,
        io: &mut crate::Io<'_>,
    ) -> Result<(), crate::verification::Stop> {
        if self.decode() {
            return Ok(());
        }
        Err(crate::verification::unfetched(name, what, io))
    }

    /// Takes `opt` if it is a provider option (ADR 0012): `-provider` as
    /// [`Providers::load`] takes it, `-propquery` as [`Providers::query`],
    /// and `-provparam`, whose value the oracle checks for its form and
    /// for a provider that is loaded, as `KeyCodecs::provparam` checks it;
    /// `-provider-path` changes nothing. `Ok(false)` for any other option.
    ///
    /// # Errors
    ///
    /// The oracle's exit code, 1, once its lines are said.
    pub fn take(
        &mut self,
        command: &str,
        opt: &str,
        value: &[u8],
        io: &mut crate::Io<'_>,
    ) -> Result<bool, u8> {
        match opt {
            "provider" => self.load(command, value, io)?,
            "propquery" => self.query(value),
            "provparam" => {
                if let Err(line) = crate::keys::codec::KeyCodecs::default().provparam(value) {
                    say!(io.stderr, command, ": ", line);
                    return Err(1);
                }
            }
            "provider-path" => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Takes the provider options of `args` in order, as the oracle loads
    /// providers while it reads its command line, for a command that reads
    /// its line whole with [`opts::Spec::parse`]: up to the first option
    /// that fails, or to the first error of the line, which the command's
    /// own parse then reports.
    ///
    /// # Errors
    ///
    /// As [`Providers::take`].
    pub fn take_all(
        &mut self,
        spec: &opts::Spec,
        args: &[Vec<u8>],
        io: &mut crate::Io<'_>,
    ) -> Result<(), u8> {
        for token in spec.parser(args) {
            let Ok(opts::Token::Opt(opt, value)) = token else {
                break;
            };
            self.take(spec.command, opt.name, value.unwrap_or_default(), io)?;
        }
        Ok(())
    }
}

/// The properties an implementation carries, by name, each a string.
pub type Properties = &'static [(&'static [u8], &'static [u8])];

/// The properties of the default provider's algorithms: digests, ciphers,
/// MACs, KDFs, key managers, signatures and key exchanges.
pub const ALGORITHMS: Properties = &[(b"provider", b"default")];

/// The properties of the default provider's encoders, decoders and file
/// store, which the oracle lists with `list -decoders -verbose`.
pub const CODECS: Properties = &[(b"provider", b"default"), (b"fips", b"yes")];

/// Whether a property query matches the default provider's algorithms
/// ([`matches`] against [`ALGORITHMS`]).
pub fn matches_default(query: &[u8]) -> bool {
    matches(query, ALGORITHMS)
}

/// Whether a property query (property(7)) matches an implementation with
/// `properties`, as both oracles match it. A query that does not parse,
/// by the man page's grammar or by naming a property twice, is no query:
/// the oracle fetches as if none were given. Otherwise every clause but a
/// preference (`?`) and a dropped property (`-`) must hold. A name the
/// implementation lacks is read as the string `no`, so `fips=no` holds of
/// the algorithms, and a test of a number against a name it lacks fails,
/// `=` and `!=` alike, so `fips!=1` fails while `provider!=1` holds. A
/// quoted value keeps its case; an unquoted one is lowercased.
pub fn matches(query: &[u8], properties: Properties) -> bool {
    let Some(clauses) = Query(query).clauses() else {
        return true;
    };
    clauses.iter().all(|clause| {
        let Clause::Test { name, equal, value } = clause else {
            return true;
        };
        let has = properties
            .iter()
            .find(|(known, _)| *known == name.as_slice())
            .map(|&(_, has)| has);
        let held = match (has, value) {
            (Some(has), Some(text)) => text.as_slice() == has,
            (Some(_), None) => false,
            (None, Some(text)) => text.as_slice() == b"no",
            (None, None) => return false,
        };
        held == *equal
    })
}

/// One clause of a property query: a test the provider must pass, its
/// value text or, as `None`, a number; or a clause that cannot fail.
enum Clause {
    Test {
        name: Vec<u8>,
        equal: bool,
        value: Option<Vec<u8>>,
    },
    Free(Vec<u8>),
}

impl Clause {
    fn name(&self) -> &[u8] {
        match self {
            Self::Test { name, .. } | Self::Free(name) => name,
        }
    }
}

/// The unread rest of a property query.
struct Query<'a>(&'a [u8]);

impl Query<'_> {
    /// The clauses, or `None` where the query does not parse.
    fn clauses(mut self) -> Option<Vec<Clause>> {
        let mut clauses: Vec<Clause> = Vec::new();
        self.skip_space();
        if self.0.is_empty() {
            return Some(clauses);
        }
        loop {
            self.skip_space();
            let clause = match self.0.first() {
                Some(b'-') => {
                    self.0 = &self.0[1..];
                    self.skip_space();
                    Clause::Free(self.name()?)
                }
                Some(b'?') => {
                    self.0 = &self.0[1..];
                    self.skip_space();
                    Clause::Free(self.test()?.name().to_vec())
                }
                _ => self.test()?,
            };
            if clauses.iter().any(|seen| seen.name() == clause.name()) {
                return None;
            }
            clauses.push(clause);
            self.skip_space();
            match self.0.split_first() {
                None => return Some(clauses),
                Some((b',', rest)) => self.0 = rest,
                Some(_) => return None,
            }
        }
    }

    /// `name`, `name=value` or `name!=value`; a bare name tests for `yes`.
    fn test(&mut self) -> Option<Clause> {
        let name = self.name()?;
        self.skip_space();
        let equal = match self.0 {
            [b'=', rest @ ..] => {
                self.0 = rest;
                true
            }
            [b'!', b'=', rest @ ..] => {
                self.0 = rest;
                false
            }
            [b'!', ..] => return None,
            _ => {
                return Some(Clause::Test {
                    name,
                    equal: true,
                    value: Some(b"yes".to_vec()),
                });
            }
        };
        self.skip_space();
        let value = self.value()?;
        Some(Clause::Test { name, equal, value })
    }

    /// A name: identifiers that start with a letter, joined by dots,
    /// lowercased.
    fn name(&mut self) -> Option<Vec<u8>> {
        let mut name = Vec::new();
        loop {
            if !self.0.first().is_some_and(u8::is_ascii_alphabetic) {
                return None;
            }
            let len = self
                .0
                .iter()
                .take_while(|&&byte| byte.is_ascii_alphanumeric() || byte == b'_')
                .count();
            name.extend(self.0[..len].iter().map(u8::to_ascii_lowercase));
            self.0 = &self.0[len..];
            match self.0.split_first() {
                Some((b'.', rest)) => {
                    name.push(b'.');
                    self.0 = rest;
                }
                _ => return Some(name),
            }
        }
    }

    /// A value: quoted text as written, unquoted text lowercased, nothing
    /// before a comma or the end as empty text, or a number (`None`)
    /// within 64 signed bits, in decimal, octal after a `0` or hex after
    /// `0x`.
    fn value(&mut self) -> Option<Option<Vec<u8>>> {
        match *self.0 {
            [] | [b',', ..] => Some(Some(Vec::new())),
            [quote @ (b'\'' | b'"'), ref rest @ ..] => {
                let end = rest.iter().position(|&byte| byte == quote)?;
                self.0 = &rest[end + 1..];
                Some(Some(rest[..end].to_vec()))
            }
            [first, ..] if first.is_ascii_alphabetic() => {
                let len = self
                    .0
                    .iter()
                    .take_while(|&&byte| !space(byte) && byte != b',')
                    .count();
                let text = self.0[..len].to_ascii_lowercase();
                self.0 = &self.0[len..];
                Some(Some(text))
            }
            [b'-', ..] => {
                self.0 = &self.0[1..];
                self.digits(10).map(|()| None)
            }
            [b'0', b'x', ..] => {
                self.0 = &self.0[2..];
                self.digits(16).map(|()| None)
            }
            [b'0', ..] => self.digits(8).map(|()| None),
            [b'1'..=b'9', ..] => self.digits(10).map(|()| None),
            _ => None,
        }
    }

    /// One or more digits of `radix`, whose value fits in 63 bits.
    fn digits(&mut self, radix: u32) -> Option<()> {
        let len = self
            .0
            .iter()
            .take_while(|&&byte| char::from(byte).is_digit(radix))
            .count();
        if len == 0 {
            return None;
        }
        let mut value: i64 = 0;
        for &byte in &self.0[..len] {
            let digit = char::from(byte).to_digit(radix)?;
            value = value
                .checked_mul(i64::from(radix))?
                .checked_add(i64::from(digit))?;
        }
        self.0 = &self.0[len..];
        Some(())
    }

    fn skip_space(&mut self) {
        let len = self.0.iter().take_while(|&&byte| space(byte)).count();
        self.0 = &self.0[len..];
    }
}

/// Whether `byte` is white space as C's `isspace` has it.
fn space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The parameters given, by name, with a repeated name refused as the
/// oracle's algorithms refuse it.
#[derive(Debug, Default)]
pub struct Given {
    params: Vec<Param>,
}

impl Given {
    /// Collects `params`; `None` when a name repeats.
    pub fn new(params: Vec<Param>) -> Option<Self> {
        Self::joining(params, &[])
    }

    /// Collects `params`, joining the octets of each repeated name in
    /// `joined` in order; `None` when any other name repeats.
    pub fn joining(params: Vec<Param>, joined: &[&str]) -> Option<Self> {
        let mut kept: Vec<Param> = Vec::with_capacity(params.len());
        for param in params {
            match kept.iter_mut().find(|seen| seen.name == param.name) {
                None => kept.push(param),
                Some(seen) if joined.contains(&param.name) => {
                    match (&mut seen.value, &param.value) {
                        (Value::Octets(seen), Value::Octets(more)) => seen.extend_from_slice(more),
                        _ => return None,
                    }
                }
                Some(_) => return None,
            }
        }
        Some(Self { params: kept })
    }

    fn get(&self, name: &str) -> Option<&Value> {
        self.params
            .iter()
            .find(|param| param.name == name)
            .map(|param| &param.value)
    }

    /// The bytes of the octet parameter `name`.
    pub fn octets(&self, name: &str) -> Option<&[u8]> {
        match self.get(name)? {
            Value::Octets(bytes) => Some(bytes),
            _ => None,
        }
    }

    /// The text of the name parameter `name`.
    pub fn text(&self, name: &str) -> Option<&[u8]> {
        match self.get(name)? {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The number parameter `name`.
    pub fn number(&self, name: &str) -> Option<i128> {
        match self.get(name)? {
            Value::Number(number) => Some(*number),
            _ => None,
        }
    }

    /// Whether `name` was given.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Whether no parameter was given, so the algorithm sets none.
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, Providers, TextError, Value, from_text};
    use crate::commands::testing::with_io;

    /// What `Providers::take` makes of one option: whether it was a
    /// provider option, or the exit code once it said why not.
    fn take(opt: &str, value: &str) -> Result<bool, u8> {
        with_io(b"", |io| {
            Providers::default().take("cmd", opt, value.as_bytes(), io)
        })
        .0
    }

    /// A `-provider` that fails to load keeps the default provider from
    /// loading all the same, so a command that writes `-writerand` as it
    /// stops has no generator, as in the oracle.
    #[test]
    fn a_provider_that_fails_to_load_still_displaces_the_default() {
        for (names, default) in [
            (&["bogus"][..], false),
            (&["default", "bogus"][..], true),
            (&["base"][..], false),
            (&[][..], true),
        ] {
            let mut providers = Providers::default();
            with_io(b"", |io| {
                for name in names {
                    let _ = providers.load("cmd", name.as_bytes(), io);
                }
            });
            assert_eq!(providers.has_default(), default, "{names:?}");
        }
    }

    #[test]
    fn provider_options_are_taken_as_adr_0012_places_them() {
        for (opt, value) in [
            ("provider", "default"),
            ("provider", "base"),
            ("provider-path", "anything"),
            ("propquery", "x"),
            ("provparam", "a=b"),
        ] {
            assert_eq!(take(opt, value), Ok(true), "-{opt} {value}");
        }
        assert_eq!(take("in", "file"), Ok(false));
        for (opt, value) in [
            ("provider", "legacy"),
            ("provparam", "x"),
            ("provparam", "bogus:a=b"),
        ] {
            assert_eq!(take(opt, value), Err(1), "-{opt} {value}");
        }
    }

    const SETTABLE: &[super::Settable] = &[
        ("key", Kind::Octets),
        ("digest", Kind::Text),
        ("size", Kind::Unsigned(64)),
        ("r", Kind::Unsigned(32)),
        ("use-l", Kind::Signed(32)),
    ];

    fn read(text: &str) -> Result<Value, TextError> {
        from_text(text.as_bytes(), SETTABLE).map(|param| param.value)
    }

    #[test]
    fn numbers_read_as_the_oracle_reads_them() {
        assert_eq!(read("size:16x"), Ok(Value::Number(16)));
        assert_eq!(read("size:0x10"), Ok(Value::Number(16)));
        assert_eq!(read("size:0X10"), Ok(Value::Number(16)));
        assert_eq!(read("hexsize:10"), Ok(Value::Number(16)));
        assert_eq!(read("size:010"), Ok(Value::Number(10)));
        for bad in [
            "size:",
            "size:0x",
            "size:-1",
            "size:+1",
            "size: 1",
            "r:4294967296",
        ] {
            assert_eq!(read(bad), Err(TextError::Malformed), "{bad}");
        }
        assert_eq!(
            read("r:4294967295"),
            Ok(Value::Number(i128::from(u32::MAX)))
        );
        assert_eq!(read("use-l:2147483648"), Err(TextError::Malformed));
        assert_eq!(read("use-l:-2147483648"), Ok(Value::Number(-2_147_483_648)));
        assert_eq!(read("use-l:--1"), Err(TextError::Malformed));
        for minus_one in [
            "use-l:-1",
            "use-l:-0x1",
            "hexuse-l:-1",
            "use-l:-01",
            "use-l:-1x",
        ] {
            assert_eq!(read(minus_one), Ok(Value::Number(0)), "{minus_one}");
        }
        assert_eq!(read("use-l:-2"), Ok(Value::Number(-2)));
    }

    #[test]
    fn property_queries_match_the_default_provider() {
        for (query, matches) in [
            ("", true),
            ("fips=no", true),
            ("provider=default,fips=no", true),
            (" provider = default ", true),
            ("\tfips=no\t", true),
            ("PROVIDER=DEFAULT", true),
            ("?fips=yes", true),
            ("-fips", true),
            ("provider!=fips", true),
            ("fips=yes", false),
            ("fips", false),
            ("provider=base", false),
            ("x", false),
            // Quoted values keep their case; empty ones are values too.
            ("provider='default'", true),
            ("provider=\"default\"", true),
            ("fips='no'", true),
            ("provider='DEFAULT'", false),
            ("provider!='DEFAULT'", true),
            ("provider=''", false),
            ("provider=\"\"", false),
            ("provider=", false),
            ("fips!=", true),
            ("fips='no''", true),
            // A name the provider lacks reads as `no`; a number never
            // equals it.
            ("foo=no", true),
            ("a.b_c.d9=no", true),
            ("foo!=no", false),
            ("foo!=1", false),
            ("fips!=0x1", false),
            ("provider!=1", true),
            ("provider=-12", false),
            ("provider=9223372036854775807", false),
            // A query that does not parse is no query.
            ("provider='default", true),
            ("fips=yes,'x'", true),
            ("fips=yes x", true),
            ("fips=yes,", true),
            (",fips=yes", true),
            ("fips=yes,FIPS=no", true),
            ("fips=yes,-fips", true),
            ("fips=yes,??x", true),
            ("fips=yes,-x=1", true),
            ("fips! =no", true),
            ("fips==no", true),
            ("provider=_x", true),
            ("_a=b", true),
            ("a..b=c", true),
            ("fips=08", true),
            ("fips=0x", true),
            ("fips=0X1", true),
            ("provider=1default", true),
            ("provider=-", true),
            ("provider=-0x1", true),
            ("provider=9223372036854775808", true),
            ("provider=-9223372036854775808", true),
            ("fips=yes,- x", false),
            ("fips=yes,? x", false),
        ] {
            assert_eq!(super::matches_default(query.as_bytes()), matches, "{query}");
        }
    }

    /// The decoders and the store carry `fips=yes` beside
    /// `provider=default`, so a query for `fips=no` finds none of them,
    /// and one for `fips=yes` finds them where it finds no algorithm.
    #[test]
    fn property_queries_match_the_decoders() {
        for (query, algorithms, codecs) in [
            ("", true, true),
            ("provider=default", true, true),
            ("fips=no", true, false),
            ("fips=yes", false, true),
            ("fips", false, true),
            ("-fips", true, true),
            ("?fips=no", true, true),
            ("fips!=yes", true, false),
            ("fips!=1", false, true),
            ("x", false, false),
            ("provider=base", false, false),
        ] {
            let query = query.as_bytes();
            assert_eq!(super::matches(query, super::ALGORITHMS), algorithms);
            assert_eq!(super::matches(query, super::CODECS), codecs);
        }
    }

    #[test]
    fn names_are_exact_and_hex_names_the_rest() {
        assert_eq!(read("KEY:k"), Err(TextError::Unknown));
        assert_eq!(read(":k"), Err(TextError::Unknown));
        assert_eq!(read("key"), Err(TextError::Malformed));
        assert_eq!(read("hexdigest:00"), Err(TextError::Malformed));
        assert_eq!(read("hexkey:0a0B"), Ok(Value::Octets(vec![10, 11].into())));
        for bad in ["hexkey:0", "hexkey:0g", "hexkey:01:02"] {
            assert_eq!(read(bad), Err(TextError::Malformed), "{bad}");
        }
        assert_eq!(read("key:a:b"), Ok(Value::Octets(b"a:b".to_vec().into())));
    }
}
