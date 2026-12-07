//! OpenSSL configuration files (config(5)), read as OpenSSL 4.1.1 reads
//! them: sections of `name = value` lines, values with quotes, escapes and
//! `$var`, `${var}`, `$(var)`, `$section::var` and `$ENV::var` expanded
//! where they are defined, `.include` of files and folders, `.pragma`,
//! comments, and lines continued with a backslash
//! (docs/research/cli-x509.md, "The configuration file").
//!
//! A logical line is read as the oracle reads it, in pieces of at most
//! [`PIECE`] bytes that each end after a newline. A piece is cut at its
//! first NUL byte, and an empty piece ends the file unless a line is under
//! way. A piece that ends in a newline or carriage return, which are
//! stripped, or an empty one ends a line; any other joins the next piece to
//! it, so a NUL also takes the newline after it. A line that ends in a
//! backslash not itself escaped loses it and is joined to the next; a piece
//! that ends in one without ending the line keeps it, to escape what the
//! next piece starts with. Lines
//! are counted across included files, as the oracle counts them for its
//! messages. A `#` outside quotes and not escaped ends a line. Then it is
//! a section header, a directive, or a `name = value` assignment, whose
//! value, like a directive's argument, loses its trailing white space
//! before its quotes and escapes are read.
//!
//! Every value is expanded when it is read, so expansion never recurses:
//! its bound is the oracle's, a value that grows past 65,535 bytes through
//! a variable is an error. Includes nest at most [`MAX_INCLUDE_DEPTH`]
//! deep and open at most [`MAX_INCLUDED_FILES`] files; past either an
//! include is skipped as one that does not open is, where the oracle stops
//! only when it runs out of file descriptors.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::stream::MAX_INPUT;

/// The longest a value may grow through variable expansion.
pub const MAX_EXPANDED: usize = 65_535;

/// How deep includes nest before one is skipped.
pub const MAX_INCLUDE_DEPTH: usize = 64;

/// How many files one load opens before an include is skipped.
pub const MAX_INCLUDED_FILES: usize = 1024;

/// The most value bytes one load keeps, so a file of lines that each
/// expand to 64 KiB cannot take gigabytes.
pub const MAX_TOTAL: usize = 64 << 20;

/// The default section's name, which `[default]` and `$default::x` name.
pub const DEFAULT_SECTION: &[u8] = b"default";

/// The UTF-8 encoding of U+FEFF, the byte-order mark.
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";

/// One section: its assignments in the order they were made. Assigning a
/// name again replaces its value and moves it to the end, as the oracle
/// orders the extensions of a section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    name: Vec<u8>,
    values: Vec<(Vec<u8>, Vec<u8>)>,
    /// Where each name's assignment is in `values`.
    index: HashMap<Vec<u8>, usize>,
}

impl Section {
    /// The section's name.
    pub fn name(&self) -> &[u8] {
        &self.name
    }

    /// The assignments, in order.
    pub fn values(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.values
    }

    /// The value of `name` in this section alone.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        let &at = self.index.get(name)?;
        self.values.get(at).map(|(_, value)| value.as_slice())
    }
}

/// A section being read. An assignment made again leaves a hole where it
/// stood rather than shifting the ones after it, so reading a file takes
/// time in proportion to its size.
#[derive(Default)]
struct Draft {
    name: Vec<u8>,
    slots: Vec<Option<(Vec<u8>, Vec<u8>)>>,
    index: HashMap<Vec<u8>, usize>,
}

impl Draft {
    fn new(name: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            ..Self::default()
        }
    }

    fn get(&self, name: &[u8]) -> Option<&[u8]> {
        let &at = self.index.get(name)?;
        let (_, value) = self.slots.get(at)?.as_ref()?;
        Some(value)
    }

    fn set(&mut self, name: Vec<u8>, value: Vec<u8>) {
        if let Some(old) = self.index.insert(name.clone(), self.slots.len())
            && let Some(slot) = self.slots.get_mut(old)
        {
            *slot = None;
        }
        self.slots.push(Some((name, value)));
    }

    fn finish(self) -> Section {
        let values: Vec<(Vec<u8>, Vec<u8>)> = self.slots.into_iter().flatten().collect();
        let index = values
            .iter()
            .enumerate()
            .map(|(at, (name, _))| (name.clone(), at))
            .collect();
        Section {
            name: self.name,
            values,
            index,
        }
    }
}

/// A configuration file as read: the default section first, then each
/// section in the order it first appeared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    sections: Vec<Section>,
    /// Where each section is in `sections`.
    index: HashMap<Vec<u8>, usize>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sections: vec![Draft::new(DEFAULT_SECTION).finish()],
            index: HashMap::from([(DEFAULT_SECTION.to_vec(), 0)]),
        }
    }
}

/// Why a configuration file did not load.
#[derive(Debug)]
pub enum ConfigError {
    /// The file did not open.
    Open(std::io::Error),
    /// A line the oracle refuses, with its number as the oracle counts.
    Syntax {
        /// The lines read up to it, in every file, from 1.
        line: usize,
        /// What is wrong with it.
        kind: SyntaxError,
    },
}

/// A line the oracle refuses, by the reason its error stack gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyntaxError {
    /// A line that is not a section, a directive or `name = value`.
    MissingEqualSign,
    /// A section header without its `]`.
    MissingCloseSquareBracket,
    /// `$name` of a variable not defined yet, or of no name at all.
    VariableHasNoValue,
    /// `${name` or `$(name` without the bracket that closes it.
    NoCloseBrace,
    /// A value that expansion grew past [`MAX_EXPANDED`] bytes.
    VariableExpansionTooLong,
    /// `.pragma` without `name:value`, or a switch that is not `true`,
    /// `on`, `false` or `off`.
    InvalidPragma,
    /// A relative `.include` under `.pragma abspath:true`.
    RelativePath,
    /// A file longer than [`MAX_INPUT`] bytes that does not end before
    /// them, which the oracle would read on.
    TooLarge,
}

impl std::fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingEqualSign => "missing equal sign",
            Self::MissingCloseSquareBracket => "missing close square bracket",
            Self::VariableHasNoValue => "variable has no value",
            Self::NoCloseBrace => "no close brace",
            Self::VariableExpansionTooLong => "variable expansion too long",
            Self::InvalidPragma => "invalid pragma",
            Self::RelativePath => "relative path",
            Self::TooLarge => "file too large",
        })
    }
}

/// A line that failed: here, or in a file it included.
enum Failure {
    Here(SyntaxError),
    Inside(ConfigError),
}

impl From<SyntaxError> for Failure {
    fn from(kind: SyntaxError) -> Self {
        Self::Here(kind)
    }
}

/// Where variables and relative includes are looked up.
pub trait Environment {
    /// The environment variable `name`.
    fn var(&self, name: &[u8]) -> Option<Vec<u8>>;
}

/// The process environment.
pub struct ProcessEnvironment;

impl Environment for ProcessEnvironment {
    fn var(&self, name: &[u8]) -> Option<Vec<u8>> {
        let name = crate::opts::os_str(name);
        // A name std cannot look up, such as one holding `=`, has no value.
        if name.is_empty() || name.as_encoded_bytes().contains(&b'=') {
            return None;
        }
        std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes)
    }
}

/// Characters of a name: letters, digits and `!%&*+,-./;?@\^_|~`, of
/// which a section name reads the backslash as an escape.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!%&*+,-./;?@\\^_|~".contains(&byte)
}

/// The byte an escape `\c` stands for, in a value or a section name.
fn unescape(byte: u8) -> u8 {
    match byte {
        b'n' => b'\n',
        b'r' => b'\r',
        b'b' => 0x08,
        b't' => b'\t',
        other => other,
    }
}

/// Characters of a variable name: letters, digits and `_`.
fn is_variable_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The white space of a configuration line: space, tab, and the ends of
/// lines. The oracle takes a vertical tab or form feed as part of a name or
/// value, where C's `isspace` would skip it.
fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn skip_spaces(text: &[u8], mut at: usize) -> usize {
    while text.get(at).is_some_and(|&byte| is_space(byte)) {
        at += 1;
    }
    at
}

fn scan(text: &[u8], mut at: usize, accept: impl Fn(u8) -> bool) -> usize {
    while text.get(at).is_some_and(|&byte| accept(byte)) {
        at += 1;
    }
    at
}

fn trim_end(text: &[u8]) -> &[u8] {
    let end = text
        .iter()
        .rposition(|&byte| !is_space(byte))
        .map_or(0, |last| last + 1);
    &text[..end]
}

/// The line up to the first `#` outside quotes that no backslash escapes.
fn without_comment(line: &[u8]) -> &[u8] {
    let mut quote = None;
    let mut at = 0;
    while let Some(&byte) = line.get(at) {
        match (quote, byte) {
            (_, b'\\') => at += 1,
            (None, b'#') => return &line[..at],
            (None, b'"' | b'\'') => quote = Some(byte),
            (Some(open), _) if byte == open => quote = None,
            _ => {}
        }
        at += 1;
    }
    line
}

/// The most bytes the oracle reads of a line at once.
const PIECE: usize = 510;

/// The pieces of a file as the oracle reads them.
struct Lines<'a> {
    rest: &'a [u8],
    /// A piece that opens with a NUL ended the file before its last byte.
    cut: bool,
}

impl<'a> Lines<'a> {
    fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            cut: false,
        }
    }

    /// The next piece: at most [`PIECE`] bytes, through the first newline,
    /// cut at its first NUL.
    fn next_piece(&mut self) -> &'a [u8] {
        let most = self.rest.len().min(PIECE);
        let end = self.rest[..most]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(most, |newline| newline + 1);
        let (piece, rest) = self.rest.split_at(end);
        self.rest = rest;
        piece.split(|&byte| byte == 0).next().unwrap_or_default()
    }

    /// The next logical line, adding each line it ends to `count`, or
    /// `None` at the end of the file.
    fn next_logical(&mut self, count: &mut usize) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        let mut under_way = false;
        loop {
            let at_end = self.rest.is_empty();
            let piece = self.next_piece();
            if piece.is_empty() && !under_way {
                self.cut = !at_end;
                return None;
            }
            let end = piece
                .iter()
                .rposition(|&byte| byte != b'\n' && byte != b'\r')
                .map_or(0, |last| last + 1);
            under_way = !piece.is_empty() && end == piece.len();
            if !under_way {
                *count += 1;
            }
            line.extend_from_slice(&piece[..end]);
            // Only a line's end continues it; a backslash a piece ends
            // with goes on to escape what the next piece starts with.
            if !under_way && line.last() == Some(&b'\\') && line.iter().rev().nth(1) != Some(&b'\\')
            {
                line.pop();
                under_way = true;
            }
            if !under_way {
                return Some(line);
            }
        }
    }
}

/// The state one load carries across the files it includes.
struct Loader<'e> {
    /// The sections, the default one first.
    sections: Vec<Draft>,
    /// Where each section is in `sections`.
    index: HashMap<Vec<u8>, usize>,
    /// The lines read so far, in every file.
    lines: usize,
    /// The index of the section assignments go to.
    current: usize,
    dollarid: bool,
    abspath: bool,
    includedir: Option<Vec<u8>>,
    files: usize,
    total: usize,
    env: &'e dyn Environment,
}

/// Where the text being read came from, for the include rules.
#[derive(Clone, Copy)]
struct Origin {
    depth: usize,
    /// Read while including a folder, whose files may not include folders.
    from_folder: bool,
}

impl Config {
    /// Reads the configuration file at `path` with the process environment.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Open`] when the file does not open, and
    /// [`ConfigError::Syntax`] for a line the oracle refuses. A file that
    /// opens but does not read, such as a folder on Unix, reads as empty,
    /// as the oracle reads it.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with(path, &ProcessEnvironment)
    }

    /// Reads the file at `path`, looking variables up in `env`.
    ///
    /// # Errors
    ///
    /// As [`Config::load`].
    pub fn load_with(path: &Path, env: &dyn Environment) -> Result<Self, ConfigError> {
        let file = std::fs::File::open(path).map_err(ConfigError::Open)?;
        let (text, more) = read_file(file);
        // One UTF-8 byte-order mark, which Windows Notepad writes, opens
        // the file the oracle is given; one in a file it includes is text.
        let text = text.strip_prefix(UTF8_BOM).unwrap_or(&text);
        Self::read_with(text, more, env)
    }

    /// Reads configuration text, looking variables up in `env`. Includes
    /// name files as a file would.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Syntax`] for a line the oracle refuses.
    pub fn parse_with(text: &[u8], env: &dyn Environment) -> Result<Self, ConfigError> {
        Self::read_with(text, false, env)
    }

    /// Reads `text`, which `more` says is the first [`MAX_INPUT`] bytes of
    /// a longer file.
    fn read_with(text: &[u8], more: bool, env: &dyn Environment) -> Result<Self, ConfigError> {
        let mut loader = Loader {
            sections: vec![Draft::new(DEFAULT_SECTION)],
            index: HashMap::from([(DEFAULT_SECTION.to_vec(), 0)]),
            lines: 0,
            current: 0,
            dollarid: false,
            abspath: false,
            includedir: None,
            files: 0,
            total: 0,
            env,
        };
        loader.read(
            text,
            more,
            Origin {
                depth: 0,
                from_folder: false,
            },
        )?;
        Ok(Self {
            sections: loader.sections.into_iter().map(Draft::finish).collect(),
            index: loader.index,
        })
    }

    /// Every section, the default one first.
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// The section called `name`.
    pub fn section(&self, name: &[u8]) -> Option<&Section> {
        self.sections.get(*self.index.get(name)?)
    }

    /// The value of `name` in `section`, or in the default section when
    /// `section` does not have it, as the oracle looks a setting up.
    pub fn value(&self, section: &[u8], name: &[u8]) -> Option<&[u8]> {
        self.section(section)
            .and_then(|found| found.get(name))
            .or_else(|| self.sections.first()?.get(name))
    }
}

impl Loader<'_> {
    /// Reads `text`, which `more` says is the first [`MAX_INPUT`] bytes of
    /// a longer file: a file the oracle would read past them is refused.
    fn read(&mut self, text: &[u8], more: bool, origin: Origin) -> Result<(), ConfigError> {
        let mut lines = Lines::new(text);
        while let Some(line) = lines.next_logical(&mut self.lines) {
            let line = without_comment(&line);
            self.line(line, origin).map_err(|failure| match failure {
                Failure::Here(kind) => ConfigError::Syntax {
                    line: self.lines,
                    kind,
                },
                Failure::Inside(error) => error,
            })?;
        }
        if more && !lines.cut {
            return Err(ConfigError::Syntax {
                line: self.lines,
                kind: SyntaxError::TooLarge,
            });
        }
        Ok(())
    }

    fn line(&mut self, line: &[u8], origin: Origin) -> Result<(), Failure> {
        let start = skip_spaces(line, 0);
        let Some(&first) = line.get(start) else {
            return Ok(());
        };
        if first == b'[' {
            // A section name takes the escapes a value does; white space
            // inside it stays, and after it only when escaped.
            let mut at = skip_spaces(line, start + 1);
            let mut name = Vec::new();
            let mut kept = 0;
            loop {
                match line.get(at) {
                    Some(b'\\') => {
                        let Some(&escaped) = line.get(at + 1) else {
                            break;
                        };
                        name.push(unescape(escaped));
                        kept = name.len();
                        at += 2;
                    }
                    Some(&byte) if is_name_byte(byte) => {
                        name.push(byte);
                        kept = name.len();
                        at += 1;
                    }
                    Some(&byte) if is_space(byte) => {
                        name.push(byte);
                        at += 1;
                    }
                    _ => break,
                }
            }
            if line.get(at) != Some(&b']') {
                return Err(SyntaxError::MissingCloseSquareBracket.into());
            }
            name.truncate(kept);
            self.current = self.index_of(&name);
            return Ok(());
        }
        let dollarid = self.dollarid;
        let accept = |byte| is_name_byte(byte) || (dollarid && byte == b'$');
        let mut name_end = scan(line, start, accept);
        let mut target = None;
        if line[name_end..].starts_with(b"::") {
            target = Some(&line[start..name_end]);
            name_end = scan(line, name_end + 2, accept);
        }
        let name_start = target.map_or(start, |section| start + section.len() + 2);
        let name = &line[name_start..name_end];
        let after = skip_spaces(line, name_end);
        let directive = |word: &[u8]| {
            name.starts_with(word)
                && target.is_none()
                && (after != start + word.len() || line.get(after) == Some(&b'='))
        };
        if directive(b".include") {
            return self.include(trim_end(argument(line, after)), origin);
        }
        if directive(b".pragma") {
            return Ok(self.pragma(trim_end(argument(line, after)))?);
        }
        if line.get(after) != Some(&b'=') {
            return Err(SyntaxError::MissingEqualSign.into());
        }
        let raw = trim_end(&line[skip_spaces(line, after + 1)..]);
        let section = match target {
            Some(section) => self.index_of(section),
            None => self.current,
        };
        let value = self.expand(raw, section)?;
        self.total = self.total.saturating_add(value.len());
        if self.total > MAX_TOTAL {
            return Err(SyntaxError::VariableExpansionTooLong.into());
        }
        if let Some(draft) = self.sections.get_mut(section) {
            draft.set(name.to_vec(), value);
        }
        Ok(())
    }

    /// A value with its quotes and escapes resolved and its variables
    /// expanded, variables looked up in section `section` first.
    fn expand(&self, raw: &[u8], section: usize) -> Result<Vec<u8>, SyntaxError> {
        let mut out = Vec::with_capacity(raw.len());
        let mut at = 0;
        while let Some(&byte) = raw.get(at) {
            at += 1;
            match byte {
                b'"' | b'\'' => {
                    while let Some(&inner) = raw.get(at) {
                        at += 1;
                        if inner == byte {
                            break;
                        }
                        if inner == b'\\'
                            && let Some(&escaped) = raw.get(at)
                        {
                            at += 1;
                            out.push(escaped);
                        } else {
                            out.push(inner);
                        }
                    }
                }
                b'\\' => {
                    let Some(&escaped) = raw.get(at) else { break };
                    at += 1;
                    out.push(unescape(escaped));
                }
                b'$' if !self.dollarid || matches!(raw.get(at), Some(b'{' | b'(')) => {
                    let (value, next) = self.variable(raw, at, section)?;
                    if out.len() + value.len() > MAX_EXPANDED {
                        return Err(SyntaxError::VariableExpansionTooLong);
                    }
                    out.extend_from_slice(&value);
                    at = next;
                }
                _ => out.push(byte),
            }
        }
        Ok(out)
    }

    /// The variable whose name starts at `at`, after its `$`, and where
    /// the text after it starts.
    fn variable<'s>(
        &'s self,
        raw: &[u8],
        mut at: usize,
        section: usize,
    ) -> Result<(Cow<'s, [u8]>, usize), SyntaxError> {
        let close = match raw.get(at) {
            Some(b'{') => Some(b'}'),
            Some(b'(') => Some(b')'),
            _ => None,
        };
        if close.is_some() {
            at += 1;
        }
        let dollarid = self.dollarid && close.is_some();
        let accept = |byte| is_variable_byte(byte) || (dollarid && byte == b'$');
        let first_end = scan(raw, at, accept);
        let (scope, name) = if raw[first_end..].starts_with(b"::") {
            let name_end = scan(raw, first_end + 2, accept);
            (Some(&raw[at..first_end]), &raw[first_end + 2..name_end])
        } else {
            (None, &raw[at..first_end])
        };
        at = scope.map_or(first_end, |scope| at + scope.len() + 2 + name.len());
        if let Some(close) = close {
            if raw.get(at) != Some(&close) {
                return Err(SyntaxError::NoCloseBrace);
            }
            at += 1;
        }
        let value = match scope {
            Some(scope) => self.lookup(scope, name),
            None => self
                .sections
                .get(section)
                .and_then(|draft| draft.get(name))
                .or_else(|| self.default_value(name))
                .map(Cow::Borrowed),
        };
        value
            .map(|value| (value, at))
            .ok_or(SyntaxError::VariableHasNoValue)
    }

    /// `$section::name`: the section's value, the environment's for `ENV`
    /// when the file sets none, then the default section's.
    fn lookup(&self, scope: &[u8], name: &[u8]) -> Option<Cow<'_, [u8]>> {
        if let Some(value) = self
            .index
            .get(scope)
            .and_then(|&at| self.sections.get(at)?.get(name))
        {
            return Some(Cow::Borrowed(value));
        }
        if scope == b"ENV"
            && let Some(value) = self.env.var(name)
        {
            return Some(Cow::Owned(value));
        }
        self.default_value(name).map(Cow::Borrowed)
    }

    fn default_value(&self, name: &[u8]) -> Option<&[u8]> {
        self.sections.first()?.get(name)
    }

    /// The index of section `name`, which is made empty when new.
    fn index_of(&mut self, name: &[u8]) -> usize {
        if let Some(&at) = self.index.get(name) {
            return at;
        }
        self.index.insert(name.to_vec(), self.sections.len());
        self.sections.push(Draft::new(name));
        self.sections.len() - 1
    }

    fn pragma(&mut self, text: &[u8]) -> Result<(), SyntaxError> {
        let colon = text
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(SyntaxError::InvalidPragma)?;
        let name = trim_end(&text[..colon]);
        let value = &text[skip_spaces(text, colon + 1)..];
        let switch = || {
            if value.eq_ignore_ascii_case(b"true") || value.eq_ignore_ascii_case(b"on") {
                Ok(true)
            } else if value.eq_ignore_ascii_case(b"false") || value.eq_ignore_ascii_case(b"off") {
                Ok(false)
            } else {
                Err(SyntaxError::InvalidPragma)
            }
        };
        match name {
            b"dollarid" => self.dollarid = switch()?,
            b"abspath" => self.abspath = switch()?,
            b"includedir" => self.includedir = Some(value.to_vec()),
            _ => {}
        }
        Ok(())
    }

    fn include(&mut self, raw: &[u8], origin: Origin) -> Result<(), Failure> {
        let path = self.expand(raw, self.current)?;
        let relative = !crate::opts::path(&path).is_absolute();
        if self.abspath && relative {
            return Err(SyntaxError::RelativePath.into());
        }
        let prefix = if relative {
            self.env
                .var(b"OPENSSL_CONF_INCLUDE")
                .or_else(|| self.includedir.clone())
        } else {
            None
        };
        let full: PathBuf = match prefix {
            Some(mut prefix) => {
                prefix.push(b'/');
                prefix.extend_from_slice(&path);
                crate::opts::path(&prefix).into_owned()
            }
            None => crate::opts::path(&path).into_owned(),
        };
        if origin.depth >= MAX_INCLUDE_DEPTH {
            return Ok(());
        }
        let inner = Origin {
            depth: origin.depth + 1,
            from_folder: origin.from_folder,
        };
        match std::fs::metadata(&full) {
            Ok(metadata) if metadata.is_dir() => {
                if origin.from_folder {
                    return Ok(());
                }
                let Ok(entries) = std::fs::read_dir(&full) else {
                    return Ok(());
                };
                for entry in entries.flatten() {
                    let name = entry.file_name().into_encoded_bytes();
                    let lower = name.to_ascii_lowercase();
                    let is_file = std::fs::metadata(entry.path()).is_ok_and(|m| m.is_file());
                    if !is_file || !(lower.ends_with(b".cnf") || lower.ends_with(b".conf")) {
                        continue;
                    }
                    let folder = Origin {
                        from_folder: true,
                        ..inner
                    };
                    self.include_file(&entry.path(), folder)?;
                }
                Ok(())
            }
            // Only a regular file is read: a device such as /dev/zero
            // would never end.
            Ok(metadata) if metadata.is_file() => self.include_file(&full, inner),
            Ok(_) | Err(_) => Ok(()),
        }
    }

    fn include_file(&mut self, path: &Path, origin: Origin) -> Result<(), Failure> {
        if self.files >= MAX_INCLUDED_FILES {
            return Ok(());
        }
        self.files += 1;
        let Ok(file) = std::fs::File::open(path) else {
            return Ok(());
        };
        let (text, more) = read_file(file);
        self.read(&text, more, origin).map_err(Failure::Inside)
    }
}

/// The first [`MAX_INPUT`] bytes of `file`, and whether it holds more. A
/// file that opens but does not read, such as a folder on Unix, is empty.
fn read_file(file: std::fs::File) -> (Vec<u8>, bool) {
    let limit = usize::try_from(MAX_INPUT).unwrap_or(usize::MAX);
    let mut text = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_INPUT + 1), &mut text).is_err()
    {
        text.clear();
    }
    let more = text.len() > limit;
    text.truncate(limit);
    (text, more)
}

/// A directive's argument: what follows its name, an optional `=`, and
/// white space.
fn argument(line: &[u8], after_name: usize) -> &[u8] {
    let at = if line.get(after_name) == Some(&b'=') {
        after_name + 1
    } else {
        after_name
    };
    &line[skip_spaces(line, at)..]
}

#[cfg(test)]
mod tests {
    use super::{Config, ConfigError, Environment, MAX_EXPANDED, MAX_INCLUDE_DEPTH, SyntaxError};

    struct NoEnvironment;

    impl Environment for NoEnvironment {
        fn var(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
    }

    fn parse(text: &[u8]) -> Result<Config, ConfigError> {
        Config::parse_with(text, &NoEnvironment)
    }

    fn kind(result: Result<Config, ConfigError>) -> Option<SyntaxError> {
        match result {
            Err(ConfigError::Syntax { kind, .. }) => Some(kind),
            _ => None,
        }
    }

    #[test]
    fn expansion_stops_at_the_oracles_bound() {
        let a = "x".repeat(MAX_EXPANDED - 1);
        let fits = format!("a={a}\n[e]\nv=y$a\n");
        let parsed = parse(fits.as_bytes());
        let value = parsed.as_ref().ok().and_then(|c| c.value(b"e", b"v"));
        assert_eq!(value.map(<[u8]>::len), Some(MAX_EXPANDED));
        let over = format!("a={a}\n[e]\nv=yy$a\n");
        assert_eq!(
            kind(parse(over.as_bytes())),
            Some(SyntaxError::VariableExpansionTooLong)
        );
    }

    #[test]
    fn a_doubling_chain_stops_at_the_bound() {
        let mut text = String::from("a=xxxxxxxx\nb0=$a$a\n");
        for i in 1..20 {
            text.push_str(&format!("b{i}=$b{prev}$b{prev}\n", prev = i - 1));
        }
        assert_eq!(
            kind(parse(text.as_bytes())),
            Some(SyntaxError::VariableExpansionTooLong)
        );
    }

    #[test]
    fn a_self_including_file_stops_at_the_depth_bound() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-config-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("self.cnf");
        // Forward slashes: the parser reads a backslash as an escape, and
        // Windows takes either separator.
        let path = file.display().to_string().replace('\\', "/");
        let text = format!(".include {path}\n[e]\ncount=$count+\n");
        let written = std::fs::write(&file, format!("count=\n{text}"));
        assert!(written.is_ok(), "{written:?}");
        let loaded = Config::load_with(&file, &NoEnvironment);
        let _ = std::fs::remove_dir_all(&dir);
        let count = loaded
            .ok()
            .and_then(|config| config.value(b"e", b"count").map(<[u8]>::len));
        // The top file and 64 nested copies each add one.
        assert_eq!(MAX_INCLUDE_DEPTH, 64);
        assert_eq!(count, Some(65));
    }

    // A file the oracle would read past MAX_INPUT bytes is refused; one a
    // NUL ends before them reads as the oracle reads it.
    #[test]
    fn a_file_past_the_input_bound_is_refused_unless_a_nul_ends_it() {
        let dir = std::env::temp_dir().join(format!("oxi-ssl-config-big-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let limit = usize::try_from(super::MAX_INPUT).unwrap_or(usize::MAX);
        let mut text = b"[e]\nv = 1\n".to_vec();
        text.resize(limit + 1, b'\n');
        let long = dir.join("long.cnf");
        let written = std::fs::write(&long, &text);
        assert!(written.is_ok(), "{written:?}");
        let refused = kind(Config::load_with(&long, &NoEnvironment));
        text[11] = 0;
        let written = std::fs::write(&long, &text);
        assert!(written.is_ok(), "{written:?}");
        let read = Config::load_with(&long, &NoEnvironment);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(refused, Some(SyntaxError::TooLarge));
        assert_eq!(
            read.ok()
                .and_then(|c| c.value(b"e", b"v").map(<[u8]>::to_vec)),
            Some(b"1".to_vec())
        );
    }

    #[test]
    fn values_follow_the_oracles_quoting_and_escapes() {
        let config = parse(b"x=1\n[e]\na = \"  q  \"  \nb = a\\nb # c\nc='$x'$x\\$x\n");
        let get = |name: &[u8]| {
            config
                .as_ref()
                .ok()
                .and_then(|c| c.value(b"e", name))
                .map(<[u8]>::to_vec)
        };
        assert_eq!(get(b"a"), Some(b"  q  ".to_vec()));
        assert_eq!(get(b"b"), Some(b"a\nb".to_vec()));
        assert_eq!(get(b"c"), Some(b"$x1$x".to_vec()));
    }

    #[test]
    fn a_missing_variable_and_bracket_fail() {
        assert_eq!(
            kind(parse(b"[e]\nv=$nope\n")),
            Some(SyntaxError::VariableHasNoValue)
        );
        assert_eq!(
            kind(parse(b"[e\nv=1\n")),
            Some(SyntaxError::MissingCloseSquareBracket)
        );
        assert_eq!(kind(parse(b"v\n")), Some(SyntaxError::MissingEqualSign));
    }
}
