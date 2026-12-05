//! A lenient tag-length-value tree that the DER mutators and the crash
//! minimizer edit.
//!
//! It reads what DER and BER put in identifier and length octets, without
//! judging it: a length in more octets than it needs is kept in that form,
//! and bytes that do not parse as an element stay as they are. Encoding
//! writes each length from the contents unless a mutation fixed it, so a
//! change deep in the tree keeps every enclosing length right.

use std::borrow::Cow;

/// How an element's length octets are written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Length {
    /// The contents' length in the fewest octets.
    Minimal,
    /// The contents' length in the long form with this many octets.
    Long(usize),
    /// A declared length that need not match the contents, in the fewest
    /// octets.
    Value(usize),
    /// These exact length octets.
    Fixed(Vec<u8>),
}

/// An element's contents, borrowed from the input until a mutation
/// changes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    /// Contents kept as bytes.
    Primitive(Cow<'a, [u8]>),
    /// Contents that parsed as a series of elements.
    Constructed(Vec<Node<'a>>),
}

/// One element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node<'a> {
    /// The identifier octets.
    pub tag: Cow<'a, [u8]>,
    /// The length octets.
    pub length: Length,
    /// The contents.
    pub body: Body<'a>,
}

/// The elements of an input, then whatever bytes after them did not parse.
#[derive(Debug)]
pub struct Tree<'a> {
    nodes: Vec<Node<'a>>,
    trailer: &'a [u8],
}

/// How deep parsing descends; deeper contents stay bytes.
const MAX_DEPTH: usize = 80;

impl<'a> Node<'a> {
    /// A primitive element.
    pub fn primitive(tag: Vec<u8>, contents: Vec<u8>) -> Self {
        Self {
            tag: Cow::Owned(tag),
            length: Length::Minimal,
            body: Body::Primitive(Cow::Owned(contents)),
        }
    }

    /// Bytes that did not parse as an element, kept as they are: no
    /// identifier and no length.
    fn raw(bytes: &'a [u8]) -> Self {
        Self {
            tag: Cow::Borrowed(&[]),
            length: Length::Fixed(Vec::new()),
            body: Body::Primitive(Cow::Borrowed(bytes)),
        }
    }

    /// A constructed element.
    pub fn constructed(tag: Vec<u8>, children: Vec<Self>) -> Self {
        Self {
            tag: Cow::Owned(tag),
            length: Length::Minimal,
            body: Body::Constructed(children),
        }
    }

    /// The length of the encoded contents.
    pub fn contents_len(&self) -> usize {
        match &self.body {
            Body::Primitive(contents) => contents.len(),
            Body::Constructed(children) => children.iter().map(Self::encoded_len).sum(),
        }
    }

    fn encoded_len(&self) -> usize {
        let contents = self.contents_len();
        self.tag.len() + self.length_octets(contents).len() + contents
    }

    fn length_octets(&self, contents: usize) -> Octets {
        match &self.length {
            Length::Minimal => minimal(contents),
            Length::Value(value) => minimal(*value),
            Length::Fixed(octets) => Octets::from(octets),
            Length::Long(count) => {
                let be = contents.to_be_bytes();
                let significant = be.iter().skip_while(|&&octet| octet == 0).count();
                if significant > *count || *count > be.len() {
                    minimal(contents)
                } else {
                    let mut octets = Octets::from(&[0x80 | *count as u8]);
                    octets.extend(&be[be.len() - count..]);
                    octets
                }
            }
        }
    }

    /// The element as bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// Writes the identifier, then the contents, then slides the length
    /// octets in between once the contents' length is known.
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.tag);
        let start = out.len();
        match &self.body {
            Body::Primitive(contents) => out.extend_from_slice(contents),
            Body::Constructed(children) => {
                for child in children {
                    child.encode_into(out);
                }
            }
        }
        let octets = self.length_octets(out.len() - start);
        out.splice(start..start, octets.as_slice().iter().copied());
    }
}

/// Length octets, kept on the stack.
struct Octets {
    bytes: [u8; 16],
    len: usize,
}

impl Octets {
    fn from(octets: &[u8]) -> Self {
        let mut out = Self {
            bytes: [0; 16],
            len: 0,
        };
        out.extend(octets);
        out
    }

    fn extend(&mut self, octets: &[u8]) {
        for &octet in octets {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = octet;
                self.len += 1;
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn len(&self) -> usize {
        self.len
    }
}

fn minimal(len: usize) -> Octets {
    if len < 0x80 {
        return Octets::from(&[len as u8]);
    }
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|&&octet| octet == 0).count();
    let mut octets = Octets::from(&[0x80 | (be.len() - skip) as u8]);
    octets.extend(&be[skip..]);
    octets
}

/// Splits one element off `input`: its identifier, its length form, its
/// contents, and the rest.
/// One element split off the input, before its contents are parsed.
struct Element<'a> {
    tag: &'a [u8],
    length: Length,
    contents: &'a [u8],
}

fn split(input: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let first = *input.first()?;
    let mut tag_len = 1;
    if first & 0x1f == 0x1f {
        while input.get(tag_len)? & 0x80 != 0 {
            tag_len += 1;
            if tag_len > 6 {
                return None;
            }
        }
        tag_len += 1;
    }
    let (tag, rest) = input.split_at(tag_len);
    let (&len_first, rest) = rest.split_first()?;
    let (len, form, rest) = if len_first < 0x80 {
        (usize::from(len_first), Length::Minimal, rest)
    } else {
        let count = usize::from(len_first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (octets, rest) = rest.split_at_checked(count)?;
        let len = octets
            .iter()
            .fold(0usize, |len, &octet| len << 8 | usize::from(octet));
        let form = if minimal(len).len() == count + 1 {
            Length::Minimal
        } else {
            Length::Long(count)
        };
        (len, form, rest)
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    Some((
        Element {
            tag,
            length: form,
            contents,
        },
        rest,
    ))
}

fn parse_nodes(mut input: &[u8], depth: usize) -> (Vec<Node<'_>>, &[u8]) {
    let mut nodes = Vec::new();
    while let Some((
        Element {
            tag,
            length,
            contents,
        },
        rest,
    )) = split(input)
    {
        let body = if tag[0] & 0x20 != 0 && depth < MAX_DEPTH {
            match parse_nodes(contents, depth + 1) {
                (children, _) if children.is_empty() => Body::Primitive(Cow::Borrowed(contents)),
                (children, []) => Body::Constructed(children),
                (mut children, rest) => {
                    children.push(Node::raw(rest));
                    Body::Constructed(children)
                }
            }
        } else {
            Body::Primitive(Cow::Borrowed(contents))
        };
        nodes.push(Node {
            tag: Cow::Borrowed(tag),
            length,
            body,
        });
        input = rest;
    }
    (nodes, input)
}

/// The whole encoding of every constructed element in `input`, outermost
/// first, down to `depth` levels.
pub fn constructed_elements(input: &[u8], depth: usize) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut rest = input;
    while depth > 0
        && let Some((element, after)) = split(rest)
    {
        if element.tag.first().is_some_and(|tag| tag & 0x20 != 0) {
            found.push(&rest[..rest.len() - after.len()]);
            found.extend(constructed_elements(element.contents, depth - 1));
        }
        rest = after;
    }
    found
}

/// The path of child indices to the element at preorder position `index`.
fn path_to(nodes: &[Node<'_>], index: &mut usize, path: &mut Vec<usize>) -> bool {
    for (position, node) in nodes.iter().enumerate() {
        path.push(position);
        if *index == 0 {
            return true;
        }
        *index -= 1;
        if let Body::Constructed(children) = &node.body
            && path_to(children, index, path)
        {
            return true;
        }
        path.pop();
    }
    false
}

impl<'a> Tree<'a> {
    /// Parses as many elements as `input` holds.
    pub fn parse(input: &'a [u8]) -> Self {
        let (nodes, trailer) = parse_nodes(input, 0);
        Self { nodes, trailer }
    }

    /// The tree as bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for node in &self.nodes {
            node.encode_into(&mut out);
        }
        out.extend_from_slice(self.trailer);
        out
    }

    /// How many elements the tree holds, at every depth.
    pub fn count(&self) -> usize {
        fn count(nodes: &[Node<'_>]) -> usize {
            nodes
                .iter()
                .map(|node| match &node.body {
                    Body::Constructed(children) => 1 + count(children),
                    Body::Primitive(_) => 1,
                })
                .sum()
        }
        count(&self.nodes)
    }

    /// The list that holds the element at preorder `index`, and its
    /// position there.
    fn locate(&mut self, index: usize) -> Option<(&mut Vec<Node<'a>>, usize)> {
        let mut path = Vec::new();
        let mut remaining = index;
        if !path_to(&self.nodes, &mut remaining, &mut path) {
            return None;
        }
        let (&last, parents) = path.split_last()?;
        let mut list = &mut self.nodes;
        for &position in parents {
            list = match &mut list.get_mut(position)?.body {
                Body::Constructed(children) => children,
                Body::Primitive(_) => return None,
            };
        }
        Some((list, last))
    }

    /// A copy of the element at preorder `index`.
    pub fn node(&self, index: usize) -> Option<Node<'a>> {
        let mut path = Vec::new();
        let mut remaining = index;
        if !path_to(&self.nodes, &mut remaining, &mut path) {
            return None;
        }
        let mut list = &self.nodes;
        let (&last, parents) = path.split_last()?;
        for &position in parents {
            list = match &list.get(position)?.body {
                Body::Constructed(children) => children,
                Body::Primitive(_) => return None,
            };
        }
        list.get(last).cloned()
    }

    /// Calls `edit` on the element at preorder `index`.
    pub fn with_node(&mut self, index: usize, edit: impl FnOnce(&mut Node<'a>)) {
        if let Some((list, position)) = self.locate(index)
            && let Some(node) = list.get_mut(position)
        {
            edit(node);
        }
    }

    /// Replaces a constructed element with its children.
    pub fn unwrap(&mut self, index: usize) {
        if let Some((list, position)) = self.locate(index)
            && let Some(Body::Constructed(children)) = list.get(position).map(|node| &node.body)
        {
            let children = children.clone();
            list.splice(position..=position, children);
        }
    }

    /// Swaps an element with one of its siblings, chosen by `choice`.
    pub fn swap_with_sibling(&mut self, index: usize, choice: u64) {
        if let Some((list, position)) = self.locate(index) {
            let other = usize::try_from(choice).unwrap_or(0) % list.len();
            list.swap(position, other);
        }
    }

    /// Writes an element twice.
    pub fn duplicate(&mut self, index: usize) {
        if let Some((list, position)) = self.locate(index) {
            let copy = list[position].clone();
            list.insert(position, copy);
        }
    }

    /// Deletes an element.
    pub fn remove(&mut self, index: usize) {
        if let Some((list, position)) = self.locate(index) {
            list.remove(position);
        }
    }

    /// Inserts `node` before the element at preorder `index`.
    pub fn insert_before(&mut self, index: usize, node: Node<'a>) {
        if let Some((list, position)) = self.locate(index) {
            list.insert(position, node);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Length, Tree};

    const CERT: &[u8] = include_bytes!("../../oxi-ssl-conformance/vectors/oracle-der/cert.der");

    #[test]
    fn parse_then_encode_gives_back_the_input() {
        assert_eq!(Tree::parse(CERT).encode(), CERT);
    }

    #[test]
    fn bytes_after_the_last_child_become_a_node_of_their_own() {
        let input = [0x30, 0x05, 0x02, 0x01, 0x05, 0xff, 0x80];
        let mut tree = Tree::parse(&input);
        assert_eq!(tree.count(), 3);
        tree.remove(2);
        assert_eq!(tree.encode(), [0x30, 0x03, 0x02, 0x01, 0x05]);
    }

    #[test]
    fn unparsed_bytes_survive_as_a_trailer() {
        let input = [0x30, 0x03, 0x02, 0x01, 0x05, 0xff, 0x80];
        assert_eq!(Tree::parse(&input).encode(), input);
    }

    #[test]
    fn removing_an_element_fixes_every_enclosing_length() {
        let mut tree = Tree::parse(&[0x30, 0x08, 0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06]);
        tree.remove(2);
        assert_eq!(tree.encode(), [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x06]);
    }

    #[test]
    fn a_long_form_length_keeps_its_form() {
        let input = [0x04, 0x81, 0x01, 0xaa];
        let mut tree = Tree::parse(&input);
        tree.with_node(0, |node| assert_eq!(node.length, Length::Long(1)));
        assert_eq!(tree.encode(), input);
    }

    #[test]
    fn a_declared_length_is_written_as_given() {
        let mut tree = Tree::parse(&[0x04, 0x01, 0xaa]);
        tree.with_node(0, |node| node.length = Length::Value(5));
        assert_eq!(tree.encode(), [0x04, 0x05, 0xaa]);
    }
}
