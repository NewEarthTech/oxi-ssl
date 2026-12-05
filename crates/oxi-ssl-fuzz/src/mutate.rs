//! Mutators: byte-level ones for every target, and ones that know DER,
//! PEM, and argument lists for the targets that read them.

use std::borrow::Cow;

use crate::der_tree::{Body, Length, Node, Tree};
use crate::rng::Rng;

/// What a target reads, which decides the mutators and the dictionary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// DER bytes.
    Der,
    /// PEM text, whose blocks hold DER.
    Pem,
    /// A command line: arguments separated by NUL bytes.
    Args,
    /// TLS records: a control byte, then records or inner plaintexts.
    Tls,
}

/// Values that sit on a boundary of some length or integer field.
const BOUNDARY: [&[u8]; 18] = [
    &[0x00],
    &[0x01],
    &[0x7f],
    &[0x80],
    &[0x81],
    &[0xff],
    &[0x1f],
    &[0x20],
    &[0x3f],
    &[0x40],
    &[0x00, 0x00],
    &[0x00, 0x80],
    &[0x7f, 0xff],
    &[0x80, 0x00],
    &[0xff, 0xff],
    &[0x00, 0x00, 0x00, 0x00],
    &[0x7f, 0xff, 0xff, 0xff],
    &[0xff, 0xff, 0xff, 0xff],
];

/// The most mutations stacked on one input.
const MAX_STACK: usize = 6;

/// Builds new inputs from corpus entries.
pub struct Mutator {
    format: Format,
    dictionary: Vec<Vec<u8>>,
    max_len: usize,
}

impl Mutator {
    /// A mutator for `format` that draws tokens from `dictionary` and keeps
    /// every input at or under `max_len` bytes.
    pub fn new(format: Format, dictionary: Vec<Vec<u8>>, max_len: usize) -> Self {
        Self {
            format,
            dictionary,
            max_len,
        }
    }

    /// A mutant of `base`; `other` is a second corpus entry for splicing.
    /// Up to [`MAX_STACK`] mutations stack, about six in ten of them ones
    /// that know the format.
    pub fn mutate(&self, rng: &mut Rng, base: &[u8], other: &[u8]) -> Vec<u8> {
        let rounds = rng.small(MAX_STACK);
        let structured = (0..rounds).filter(|_| rng.below(10) < 6).count();
        let mut out = match self.format {
            _ if structured == 0 => base.to_vec(),
            Format::Der => self.der(rng, base, other, structured),
            Format::Pem => {
                let mut out = base.to_vec();
                for _ in 0..structured {
                    self.pem(rng, &mut out, other);
                }
                out
            }
            Format::Args => {
                let mut out = base.to_vec();
                for _ in 0..structured {
                    self.args(rng, &mut out);
                }
                out
            }
            Format::Tls => {
                let mut out = base.to_vec();
                for _ in 0..structured {
                    self.tls(rng, &mut out, other);
                }
                out
            }
        };
        for _ in structured..rounds {
            self.bytes(rng, &mut out, other);
        }
        out.truncate(self.max_len);
        out
    }

    fn token<'a>(&'a self, rng: &mut Rng) -> &'a [u8] {
        rng.pick(&self.dictionary).map_or(&[], Vec::as_slice)
    }

    /// One byte-level mutation.
    pub fn bytes(&self, rng: &mut Rng, out: &mut Vec<u8>, other: &[u8]) {
        let len = out.len();
        match rng.below(12) {
            0 if len > 0 => {
                let at = rng.below(len);
                out[at] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let at = rng.below(len);
                out[at] = rng.byte();
            }
            2 => {
                let at = rng.below(len + 1);
                let count = rng.small(8);
                let fill: Vec<u8> = (0..count).map(|_| rng.byte()).collect();
                out.splice(at..at, fill);
            }
            3 if len > 0 => {
                let at = rng.below(len);
                let count = rng.small(len - at);
                out.drain(at..at + count);
            }
            4 if len > 1 => {
                let from = rng.below(len);
                let count = rng.small(len - from);
                let to = rng.below(len);
                let chunk = out[from..from + count].to_vec();
                let end = (to + count).min(len);
                out.splice(to..end, chunk);
            }
            5 if len > 1 => {
                let from = rng.below(len);
                let count = rng.small(len - from);
                let to = rng.below(len + 1);
                let chunk = out[from..from + count].to_vec();
                out.splice(to..to, chunk);
            }
            6 if !other.is_empty() => {
                let from = rng.below(other.len());
                let count = rng.small(other.len() - from);
                let at = rng.below(len + 1);
                let end = if rng.one_in(2) {
                    (at + count).min(len)
                } else {
                    at
                };
                out.splice(at..end, other[from..from + count].iter().copied());
            }
            7 if !other.is_empty() => {
                let cut = rng.below(len + 1);
                let from = rng.below(other.len() + 1);
                out.truncate(cut);
                out.extend_from_slice(&other[from..]);
            }
            8 if len > 0 => {
                let value = rng.pick(&BOUNDARY).copied().unwrap_or_default();
                let at = rng.below(len);
                let end = (at + value.len()).min(len);
                out.splice(at..end, value.iter().copied());
            }
            9 if len > 0 => {
                let at = rng.below(len);
                let delta = rng.small(16) as u8;
                out[at] = if rng.one_in(2) {
                    out[at].wrapping_add(delta)
                } else {
                    out[at].wrapping_sub(delta)
                };
            }
            10 => {
                let token = self.token(rng).to_vec();
                let at = rng.below(len + 1);
                let end = if rng.one_in(2) {
                    (at + token.len()).min(len)
                } else {
                    at
                };
                out.splice(at..end, token);
            }
            _ if len > 0 => out.truncate(rng.below(len)),
            _ => out.push(rng.byte()),
        }
    }

    /// `count` mutations of the DER tree of `input`, each of a tag, a
    /// length's form or value, the nesting, the order of elements, or a
    /// primitive's contents, then the tree written back out.
    pub fn der<'a>(
        &self,
        rng: &mut Rng,
        input: &'a [u8],
        other: &'a [u8],
        count: usize,
    ) -> Vec<u8> {
        let mut tree = Tree::parse(input);
        if tree.count() == 0 {
            let mut out = input.to_vec();
            self.bytes(rng, &mut out, other);
            return out;
        }
        for _ in 0..count {
            let target = rng.below(tree.count());
            match rng.below(11) {
                0 => tree.with_node(target, |node| retag(rng, node)),
                1 => tree.with_node(target, |node| reshape_length(rng, node)),
                2 => tree.with_node(target, |node| relength(rng, node)),
                3 => tree.with_node(target, |node| wrap(rng, node)),
                4 => tree.unwrap(target),
                5 => tree.swap_with_sibling(target, rng.next_u64()),
                6 => tree.duplicate(target),
                7 => tree.remove(target),
                8 => {
                    let donor = Tree::parse(other);
                    let size = donor.count();
                    if let Some(node) = (size > 0).then(|| donor.node(rng.below(size))).flatten() {
                        tree.insert_before(target, node);
                    }
                }
                9 => {
                    let token = self.token(rng).to_vec();
                    tree.with_node(target, |node| set_contents(node, token));
                }
                _ => tree.with_node(target, |node| {
                    if let Body::Primitive(contents) = &mut node.body {
                        self.bytes(rng, contents.to_mut(), &[]);
                    }
                }),
            }
            if tree.count() == 0 {
                break;
            }
        }
        tree.encode()
    }

    /// One mutation of PEM text: its labels, lines, padding, or headers, or
    /// a DER mutation of a block's contents written back as PEM.
    pub fn pem(&self, rng: &mut Rng, out: &mut Vec<u8>, other: &[u8]) {
        let text = out.clone();
        let Some(block) = PemBlock::find(&text) else {
            if rng.one_in(2) {
                let der = if other.is_empty() {
                    out.clone()
                } else {
                    other.to_vec()
                };
                *out = oxi_ssl_pem::encode("PRIVATE KEY", &der).as_bytes().to_vec();
            } else {
                self.bytes(rng, out, other);
            }
            return;
        };
        match rng.below(9) {
            0 => {
                let label = self.label(rng);
                *out = block.with_label(&label, &label);
            }
            1 => {
                let label = self.label(rng);
                *out = block.with_label(block.label, &label);
            }
            2 => {
                let width = *rng.pick(&[1, 4, 63, 64, 65, 76, 4096]).unwrap_or(&64);
                let eol: &[u8] = if rng.one_in(3) { b"\r\n" } else { b"\n" };
                *out = block.with_body(&rewrap(block.body_symbols(), width, eol));
            }
            3 => {
                let mut symbols = block.body_symbols();
                match rng.below(3) {
                    0 => symbols.retain(|&byte| byte != b'='),
                    1 => symbols.push(b'='),
                    _ => {
                        let at = rng.below(symbols.len() + 1);
                        symbols.insert(at, b'=');
                    }
                }
                *out = block.with_body(&rewrap(symbols, 64, b"\n"));
            }
            4 => {
                let header: &[u8] = rng
                    .pick(&[
                        &b"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n"[..],
                        b"Comment: x\n",
                        b"\n",
                        b" \t\r\n",
                        b":\n",
                    ])
                    .copied()
                    .unwrap_or_default();
                let mut body = header.to_vec();
                body.extend_from_slice(block.body);
                *out = block.with_body(&body);
            }
            5 => {
                let body = block.body;
                let at = rng.below(body.len() + 1);
                let insert: &[u8] = rng
                    .pick(&[
                        &b"\n"[..],
                        b"\r\n",
                        b" ",
                        b"\t",
                        b"\n\n",
                        b"-----",
                        b"-----END X-----\n",
                    ])
                    .copied()
                    .unwrap_or_default();
                let mut changed = body[..at].to_vec();
                changed.extend_from_slice(insert);
                changed.extend_from_slice(&body[at..]);
                *out = block.with_body(&changed);
            }
            6 => {
                let Ok(decoded) = oxi_ssl_pem::base64::decode(&block.body_symbols()) else {
                    self.bytes(rng, out, other);
                    return;
                };
                let der = self.der(rng, &decoded, other, 1);
                let label = String::from_utf8_lossy(block.label).into_owned();
                let mut text = block.before.to_vec();
                text.extend_from_slice(oxi_ssl_pem::encode(&label, &der).as_bytes());
                text.extend_from_slice(block.after);
                *out = text;
            }
            7 => match rng.below(4) {
                0 => out.truncate(block.end_line_start),
                1 => {
                    let copy = out[block.start..].to_vec();
                    out.extend_from_slice(&copy);
                }
                2 => {
                    let mut text = self.token(rng).to_vec();
                    text.push(b'\n');
                    text.extend_from_slice(out);
                    *out = text;
                }
                _ => {
                    while out.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
                        out.pop();
                    }
                }
            },
            _ => self.bytes(rng, out, other),
        }
    }

    fn label(&self, rng: &mut Rng) -> Vec<u8> {
        let token = self.token(rng);
        if !token.is_empty() && token.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
            token.to_vec()
        } else {
            b"PRIVATE KEY".to_vec()
        }
    }

    /// One mutation of a NUL-separated argument list.
    pub fn args(&self, rng: &mut Rng, out: &mut Vec<u8>) {
        let mut args: Vec<Vec<u8>> = out.split(|&byte| byte == 0).map(<[u8]>::to_vec).collect();
        let count = args.len();
        let at = rng.below(count + 1);
        match rng.below(8) {
            0 => args.insert(at, self.token(rng).to_vec()),
            1 if at < count => args[at] = self.token(rng).to_vec(),
            2 if at < count => {
                args.remove(at);
            }
            3 if at < count => {
                let copy = args[at].clone();
                args.insert(rng.below(count + 1), copy);
            }
            4 if count > 1 => {
                let other = rng.below(count);
                args.swap(at.min(count - 1), other);
            }
            5 => {
                let number: &[u8] = rng
                    .pick(&[
                        &b"0"[..],
                        b"-1",
                        b"1",
                        b"2147483647",
                        b"2147483648",
                        b"-2147483648",
                        b"-2147483649",
                        b"9223372036854775808",
                        b"1e3",
                        b"0x10",
                        b"+5",
                        b"",
                    ])
                    .copied()
                    .unwrap_or_default();
                args.insert(at, number.to_vec());
            }
            6 if at < count => {
                let mut joined = args[at].clone();
                joined.push(b'=');
                joined.extend_from_slice(self.token(rng));
                args[at] = joined;
            }
            _ if at < count => {
                let mut arg = std::mem::take(&mut args[at]);
                self.bytes(rng, &mut arg, &[]);
                args[at] = arg;
            }
            _ => args.push(b"--".to_vec()),
        }
        *out = args.join(&0u8);
    }
}

impl Mutator {
    /// One mutation of a record stream: a record or handshake length, a
    /// content type, a code point from the dictionary, or the control
    /// byte.
    pub fn tls(&self, rng: &mut Rng, out: &mut Vec<u8>, other: &[u8]) {
        let len = out.len();
        match rng.below(5) {
            0 if len > 0 => out[0] = rng.byte(),
            1 if len > 2 => {
                let at = 1 + rng.below(len - 2);
                let value = match rng.below(4) {
                    0 => 0,
                    1 => u16::from(rng.byte()),
                    2 => (1 << 14) + u16::try_from(rng.below(300)).unwrap_or(0),
                    _ => u16::from_be_bytes([out[at], out[at + 1]]).wrapping_add(1),
                };
                out[at..at + 2].copy_from_slice(&value.to_be_bytes());
            }
            2 if len > 1 => {
                let at = 1 + rng.below(len - 1);
                out[at] = *rng
                    .pick(&[20u8, 21, 22, 23, 24, 0, 1, 2, 4, 8, 11, 13, 15, 20])
                    .unwrap_or(&22);
            }
            3 => {
                let token = self.token(rng).to_vec();
                let at = rng.below(len + 1);
                out.splice(at..at, token);
            }
            _ if !other.is_empty() => {
                let start = rng.below(other.len());
                out.extend_from_slice(&other[start..]);
            }
            _ => self.bytes(rng, out, other),
        }
    }
}

fn retag(rng: &mut Rng, node: &mut Node<'_>) {
    let constructed = matches!(node.body, Body::Constructed(_));
    node.tag = Cow::Owned(match rng.below(6) {
        0 => vec![node.tag.first().copied().unwrap_or(0) ^ 0x20],
        1 => vec![node.tag.first().copied().unwrap_or(0) ^ (0x40 << rng.below(2))],
        2 => vec![u8::try_from(rng.below(31)).unwrap_or(0) | if constructed { 0x20 } else { 0 }],
        3 => vec![
            0x80 | u8::try_from(rng.below(4)).unwrap_or(0) | if constructed { 0x20 } else { 0 },
        ],
        4 => match rng.below(4) {
            0 => vec![0x1f, 0x1e],
            1 => vec![0x9f, 0x80, 0x1f],
            2 => vec![0xbf, 0x8f, 0xff, 0xff, 0xff, 0x7f],
            _ => vec![0x1f, 0x81, 0x00],
        },
        _ => vec![rng.byte()],
    });
}

fn reshape_length(rng: &mut Rng, node: &mut Node<'_>) {
    node.length = match rng.below(5) {
        0 => Length::Long(1 + rng.below(4)),
        1 => Length::Fixed(vec![0x80]),
        2 => Length::Fixed(vec![0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
        3 => Length::Fixed(vec![0x84, 0xff, 0xff, 0xff, 0xff]),
        _ => Length::Minimal,
    };
}

fn relength(rng: &mut Rng, node: &mut Node<'_>) {
    let actual = node.contents_len();
    let value = match rng.below(5) {
        0 => actual + 1,
        1 => actual.saturating_sub(1),
        2 => 0,
        3 => actual + rng.small(300),
        _ => rng.below(0x1_0000),
    };
    node.length = Length::Value(value);
}

fn wrap(rng: &mut Rng, node: &mut Node<'_>) {
    let tag = *rng
        .pick(&[0x30, 0x31, 0xa0, 0xa1, 0xa3, 0x04, 0x03])
        .unwrap_or(&0x30);
    let depth = if rng.one_in(8) { 60 + rng.below(10) } else { 1 };
    for _ in 0..depth {
        let inner = std::mem::replace(node, Node::primitive(vec![0x05], Vec::new()));
        *node = match tag {
            0x04 => Node::primitive(vec![0x04], inner.encode()),
            0x03 => {
                let mut contents = vec![0];
                contents.extend_from_slice(&inner.encode());
                Node::primitive(vec![0x03], contents)
            }
            _ => Node::constructed(vec![tag], vec![inner]),
        };
    }
}

fn set_contents(node: &mut Node<'_>, token: Vec<u8>) {
    match &mut node.body {
        Body::Primitive(contents) => *contents = Cow::Owned(token),
        Body::Constructed(children) => children.push(Node::primitive(vec![0x06], token)),
    }
}

/// The parts of the first PEM block in some text.
struct PemBlock<'a> {
    before: &'a [u8],
    label: &'a [u8],
    body: &'a [u8],
    after: &'a [u8],
    start: usize,
    end_line_start: usize,
}

impl<'a> PemBlock<'a> {
    fn find(text: &'a [u8]) -> Option<Self> {
        let start = find(text, b"-----BEGIN ", 0)?;
        let label_start = start + 11;
        let label_end = find(text, b"-----", label_start)?;
        let body_start = text[label_end..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(text.len(), |at| label_end + at + 1);
        let end_line_start = find(text, b"-----END ", body_start).unwrap_or(text.len());
        let after = text[end_line_start..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(text.len(), |at| end_line_start + at + 1);
        Some(Self {
            before: &text[..start],
            label: &text[label_start..label_end],
            body: &text[body_start..end_line_start],
            after: &text[after..],
            start,
            end_line_start,
        })
    }

    fn body_symbols(&self) -> Vec<u8> {
        self.body
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect()
    }

    fn with_label(&self, begin: &[u8], end: &[u8]) -> Vec<u8> {
        let mut text = self.before.to_vec();
        text.extend_from_slice(b"-----BEGIN ");
        text.extend_from_slice(begin);
        text.extend_from_slice(b"-----\n");
        text.extend_from_slice(self.body);
        text.extend_from_slice(b"-----END ");
        text.extend_from_slice(end);
        text.extend_from_slice(b"-----\n");
        text.extend_from_slice(self.after);
        text
    }

    fn with_body(&self, body: &[u8]) -> Vec<u8> {
        let mut text = self.before.to_vec();
        text.extend_from_slice(b"-----BEGIN ");
        text.extend_from_slice(self.label);
        text.extend_from_slice(b"-----\n");
        text.extend_from_slice(body);
        text.extend_from_slice(b"-----END ");
        text.extend_from_slice(self.label);
        text.extend_from_slice(b"-----\n");
        text.extend_from_slice(self.after);
        text
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| from + at)
}

fn rewrap(symbols: Vec<u8>, width: usize, eol: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(symbols.len() + symbols.len() / width.max(1) * 2 + 2);
    for line in symbols.chunks(width.max(1)) {
        body.extend_from_slice(line);
        body.extend_from_slice(eol);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::{Format, Mutator};
    use crate::rng::Rng;

    #[test]
    fn mutants_respect_the_length_cap() {
        let mutator = Mutator::new(Format::Der, vec![vec![0; 100]], 64);
        let mut rng = Rng::new(5);
        let base = [0x30, 0x03, 0x02, 0x01, 0x05];
        assert!((0..2_000).all(|_| mutator.mutate(&mut rng, &base, &base).len() <= 64));
    }

    #[test]
    fn pem_mutants_keep_a_begin_line_most_of_the_time() {
        let mutator = Mutator::new(Format::Pem, vec![b"PUBLIC KEY".to_vec()], 1 << 16);
        let mut rng = Rng::new(9);
        let base = oxi_ssl_pem::encode("PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01, 0x00])
            .as_bytes()
            .to_vec();
        let kept = (0..1_000)
            .filter(|_| {
                let mutant = mutator.mutate(&mut rng, &base, &base);
                mutant.windows(11).any(|window| window == b"-----BEGIN ")
            })
            .count();
        assert!(kept > 500, "{kept} of 1000 kept a BEGIN line");
    }

    #[test]
    fn argument_mutants_stay_nul_separated_lists() {
        let mutator = Mutator::new(Format::Args, vec![b"-help".to_vec()], 4096);
        let mut rng = Rng::new(2);
        let base = b"dgst\0-sha256\0-hex".to_vec();
        let mutants: Vec<Vec<u8>> = (0..500)
            .map(|_| mutator.mutate(&mut rng, &base, &base))
            .collect();
        assert!(mutants.iter().any(|m| m.windows(5).any(|w| w == b"-help")));
    }
}
