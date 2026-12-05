//! DER tests over the oracle fixtures in `vectors/oracle-der/`, which
//! `scripts/der-fixtures.sh` generates with `openssl`:
//!
//! - every fixture, and every DER that an OCTET STRING or BIT STRING inside
//!   it carries, round-trips through `Reader` and `Writer` byte for byte;
//! - more than 100,000 mutated fixtures never panic the reader, and every
//!   mutated input that the reader accepts is canonical DER;
//! - 10,000 nested SEQUENCEs stop at the nesting limit;
//! - `ber_to_der` leaves every fixture as it is, turns random BER encodings
//!   of each fixture back into the fixture, and never panics on mutated BER.

#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use oxi_ssl::asn1::{
    BitString, Error, GeneralizedTime, Ia5String, Integer, Null, ObjectIdentifier, OctetString,
    PrintableString, Reader, Tag, UtcTime, Utf8String, Writer, ber_to_der,
};
use oxi_ssl_conformance::kat::vectors_dir;

const MUTATED_INPUTS: usize = 100_000;

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir = vectors_dir().join("oracle-der");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    paths.retain(|path| path.extension().is_some_and(|ext| ext == "der"));
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let der = std::fs::read(&path).unwrap_or_else(|err| panic!("{name}: {err}"));
            (name, der)
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Sets {
    /// Rewrite SET contents through `Writer::set_of`, which sorts them.
    Sort,
    /// Rewrite SET contents in input order.
    Keep,
}

struct Walk<'a> {
    sets: Sets,
    elements: usize,
    encapsulated: Vec<&'a [u8]>,
}

/// Reads every element of `der` and writes it again, through the typed read
/// and write of each universal type that `oxi-ssl-asn1` parses.
fn rewrite(der: &[u8], sets: Sets) -> Result<(Vec<u8>, Walk<'_>), Error> {
    let mut walk = Walk {
        sets,
        elements: 0,
        encapsulated: Vec::new(),
    };
    let mut writer = Writer::new();
    rebuild(&mut walk, &mut Reader::new(der), &mut writer)?;
    Ok((writer.into_vec(), walk))
}

fn rebuild<'a>(
    walk: &mut Walk<'a>,
    reader: &mut Reader<'a>,
    writer: &mut Writer,
) -> Result<(), Error> {
    while let Some(tag) = reader.peek_tag()? {
        walk.elements += 1;
        if tag.is_constructed() {
            let mut contents = reader.read_constructed(tag)?;
            match (tag, walk.sets) {
                (Tag::SET, Sets::Sort) => writer.set_of(|w| rebuild(walk, &mut contents, w))?,
                _ => writer.constructed(tag, |w| rebuild(walk, &mut contents, w))?,
            }
            continue;
        }
        match tag {
            Tag::BOOLEAN => writer.write(&reader.read::<bool>()?),
            Tag::INTEGER => writer.integer(reader.read::<Integer>()?.as_bytes()),
            Tag::BIT_STRING => {
                let bits = reader.read::<BitString>()?;
                if bits.unused_bits() == 0 {
                    walk.encapsulated.push(bits.as_bytes());
                }
                writer.write(&bits);
            }
            Tag::OCTET_STRING => {
                let octets = reader.read::<OctetString>()?;
                walk.encapsulated.push(octets.as_bytes());
                writer.write(&octets);
            }
            Tag::NULL => writer.write(&reader.read::<Null>()?),
            Tag::OBJECT_IDENTIFIER => writer.write(&reader.read::<ObjectIdentifier>()?),
            Tag::UTF8_STRING => writer.write(&reader.read::<Utf8String>()?),
            Tag::PRINTABLE_STRING => writer.write(&reader.read::<PrintableString>()?),
            Tag::IA5_STRING => writer.write(&reader.read::<Ia5String>()?),
            Tag::UTC_TIME => writer.write(&reader.read::<UtcTime>()?),
            Tag::GENERALIZED_TIME => writer.write(&reader.read::<GeneralizedTime>()?),
            _ => {
                let element = reader.read_element()?;
                writer.element(element.tag(), element.contents());
            }
        }
    }
    Ok(())
}

#[test]
fn every_fixture_round_trips_through_reader_and_writer() {
    let fixtures = fixtures();
    let mut failures = Vec::new();
    let (mut elements, mut encapsulated) = (0, 0);
    for (name, der) in &fixtures {
        let mut pending = match rewrite(der, Sets::Sort) {
            Ok((rewritten, walk)) if rewritten == *der => {
                elements += walk.elements;
                walk.encapsulated
            }
            Ok(_) => {
                failures.push(format!("{name}: rewritten bytes differ"));
                continue;
            }
            Err(err) => {
                failures.push(format!("{name}: {err}"));
                continue;
            }
        };
        while let Some(inner) = pending.pop() {
            let Ok((rewritten, walk)) = rewrite(inner, Sets::Sort) else {
                continue;
            };
            if walk.elements == 0 {
                continue;
            }
            if rewritten != inner {
                failures.push(format!("{name}: encapsulated DER rewritten differently"));
            }
            elements += walk.elements;
            encapsulated += 1;
            pending.extend(walk.encapsulated);
        }
    }
    println!(
        "round trip: {} fixtures, {encapsulated} encapsulated DER values, {elements} elements",
        fixtures.len()
    );
    assert_eq!(failures, Vec::<String>::new());
    assert!(fixtures.len() >= 17 && encapsulated > 0);
}

/// A deterministic generator (SplitMix64), so every run mutates the same way.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// The offset of every length octet in valid DER, found with a scanner
/// separate from the crate under test.
fn length_offsets(der: &[u8], base: usize, offsets: &mut Vec<usize>) {
    let mut pos = 0;
    while pos < der.len() {
        let constructed = der[pos] & 0x20 != 0;
        let mut at = pos + 1;
        if der[pos] & 0x1f == 0x1f {
            while der[at] & 0x80 != 0 {
                at += 1;
            }
            at += 1;
        }
        let (len, octets) = match der[at] {
            short @ 0..0x80 => (usize::from(short), 1),
            long => {
                let count = usize::from(long & 0x7f);
                let len = der[at + 1..at + 1 + count]
                    .iter()
                    .fold(0, |len, &octet| len << 8 | usize::from(octet));
                (len, 1 + count)
            }
        };
        offsets.extend((at..at + octets).map(|offset| base + offset));
        let start = at + octets;
        if constructed {
            length_offsets(&der[start..start + len], base + start, offsets);
        }
        pos = start + len;
    }
}

const LENGTH_EDITS: [u8; 10] = [0x00, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0x88, 0x89, 0xff];

fn mutate(der: &[u8], lengths: &[usize], rng: &mut SplitMix64, round: usize) -> Vec<u8> {
    let mut input = der.to_vec();
    match round % 3 {
        0 => {
            for _ in 0..=rng.below(3) {
                let bit = rng.below(input.len() * 8);
                input[bit / 8] ^= 1 << (bit % 8);
            }
        }
        1 => input.truncate(rng.below(input.len())),
        _ => {
            let at = lengths[rng.below(lengths.len())];
            input[at] = match rng.below(4) {
                0 => LENGTH_EDITS[rng.below(LENGTH_EDITS.len())],
                1 => input[at].wrapping_add(1),
                2 => input[at].wrapping_sub(1),
                _ => rng.next() as u8,
            };
        }
    }
    input
}

#[test]
fn mutated_fixtures_never_panic_and_accepted_inputs_are_canonical() {
    let fixtures = fixtures();
    let per_fixture = MUTATED_INPUTS.div_ceil(fixtures.len());
    let mut rng = SplitMix64(0x6f78_692d_7373_6c00);
    let (mut inputs, mut accepted) = (0, 0);
    let mut failures = Vec::new();
    for (name, der) in &fixtures {
        let mut lengths = Vec::new();
        length_offsets(der, 0, &mut lengths);
        for round in 0..per_fixture {
            let input = mutate(der, &lengths, &mut rng, round);
            inputs += 1;
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                let Ok((rewritten, walk)) = rewrite(&input, Sets::Keep) else {
                    return None;
                };
                for inner in walk.encapsulated {
                    let _ = rewrite(inner, Sets::Keep);
                }
                Some(rewritten == input)
            }));
            match outcome {
                Err(_) => failures.push(format!("{name} round {round}: reader panicked")),
                Ok(Some(false)) => {
                    failures.push(format!("{name} round {round}: accepted non-canonical DER"))
                }
                Ok(Some(true)) => accepted += 1,
                Ok(None) => {}
            }
        }
    }
    println!(
        "mutation: {inputs} inputs, {accepted} accepted, {} rejected",
        inputs - accepted
    );
    assert_eq!(failures, Vec::<String>::new());
    assert!(inputs >= MUTATED_INPUTS);
}

fn nested_sequences(levels: usize) -> Vec<u8> {
    let mut headers = Vec::with_capacity(levels);
    let mut len = 0usize;
    for _ in 0..levels {
        let mut header = vec![0x30];
        if len < 0x80 {
            header.push(len as u8);
        } else {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|&&octet| octet == 0).count();
            header.push(0x80 | (be.len() - skip) as u8);
            header.extend_from_slice(&be[skip..]);
        }
        len += header.len();
        headers.push(header);
    }
    headers.into_iter().rev().flatten().collect()
}

#[test]
fn ten_thousand_nested_sequences_hit_the_nesting_limit() {
    let der = nested_sequences(10_000);
    assert_eq!(rewrite(&der, Sets::Keep).err(), Some(Error::NestingLimit));
}

const BER_LIMIT: usize = 1 << 20;

/// One element of valid DER, split by a scanner separate from the crate
/// under test: its identifier octets, its contents, and the input after it.
fn split_der(der: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let mut at = 1;
    if der[0] & 0x1f == 0x1f {
        while der[at] & 0x80 != 0 {
            at += 1;
        }
        at += 1;
    }
    let (len, octets) = match der[at] {
        short @ 0..0x80 => (usize::from(short), 1),
        long => {
            let count = usize::from(long & 0x7f);
            let len = der[at + 1..at + 1 + count]
                .iter()
                .fold(0, |len, &octet| len << 8 | usize::from(octet));
            (len, 1 + count)
        }
    };
    let start = at + octets;
    (&der[..at], &der[start..start + len], &der[start + len..])
}

/// A BER length for `len` bytes of contents: the minimal form, or the long
/// form padded with zero octets.
fn ber_length(len: usize, rng: &mut SplitMix64) -> Vec<u8> {
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|&&octet| octet == 0).count();
    let significant = &be[skip..];
    match rng.below(3) {
        0 if len < 0x80 => vec![len as u8],
        _ => {
            let zeros = rng.below(3).max(usize::from(significant.is_empty()));
            let mut out = vec![0x80 | (zeros + significant.len()) as u8];
            out.resize(1 + zeros, 0);
            out.extend_from_slice(significant);
            out
        }
    }
}

/// Wraps `contents` in `identifier` with a random BER length, indefinite
/// when the element is constructed and the coin says so.
fn ber_element(identifier: &[u8], contents: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut out = identifier.to_vec();
    if identifier[0] & 0x20 != 0 && rng.below(2) == 0 {
        out.push(0x80);
        out.extend_from_slice(contents);
        out.extend_from_slice(&[0, 0]);
    } else {
        out.extend(ber_length(contents.len(), rng));
        out.extend_from_slice(contents);
    }
    out
}

/// A random BER encoding of the DER elements in `der`, which X.690 section 8
/// gives the same value: lengths in the long or indefinite form, strings in
/// segments, TRUE as another nonzero octet, unused bits set, and the
/// components of each SET OF shuffled.
fn to_ber(der: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut rest = der;
    let mut elements = Vec::new();
    while !rest.is_empty() {
        let (identifier, contents, after) = split_der(rest);
        rest = after;
        elements.push(match identifier {
            [0x01] if contents == [0xff] => {
                ber_element(identifier, &[1 + rng.below(0xfe) as u8], rng)
            }
            [0x03] if rng.below(2) == 0 => bit_string_segments(contents, rng),
            [tag @ (0x04 | 0x0c | 0x13 | 0x16)] if rng.below(2) == 0 => {
                let mut segments = Vec::new();
                let mut data = contents;
                while !data.is_empty() || segments.is_empty() {
                    let take = rng.below(data.len() + 1);
                    segments.extend(ber_element(&[0x04], &data[..take], rng));
                    data = &data[take..];
                }
                ber_element(&[tag | 0x20], &segments, rng)
            }
            _ if identifier[0] & 0x20 != 0 => {
                let inner = to_ber(contents, rng);
                let inner = if identifier == [0x31] {
                    shuffle(&inner, rng)
                } else {
                    inner
                };
                ber_element(identifier, &inner, rng)
            }
            _ => ber_element(identifier, contents, rng),
        });
    }
    elements.concat()
}

/// The elements of BER `components` in a random order, for a SET OF.
fn shuffle(components: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut elements = Vec::new();
    let mut rest = components;
    while !rest.is_empty() {
        let len = ber_len(rest);
        elements.push(&rest[..len]);
        rest = &rest[len..];
    }
    for i in (1..elements.len()).rev() {
        elements.swap(i, rng.below(i + 1));
    }
    elements.concat()
}

/// The length in bytes of the first BER element of `input`.
fn ber_len(input: &[u8]) -> usize {
    let mut at = 1;
    if input[0] & 0x1f == 0x1f {
        while input[at] & 0x80 != 0 {
            at += 1;
        }
        at += 1;
    }
    match input[at] {
        0x80 => {
            let mut pos = at + 1;
            while input[pos..pos + 2] != [0, 0] {
                pos += ber_len(&input[pos..]);
            }
            pos + 2
        }
        short @ 0..0x80 => at + 1 + usize::from(short),
        long => {
            let count = usize::from(long & 0x7f);
            let len = input[at + 1..at + 1 + count]
                .iter()
                .fold(0, |len, &octet| len << 8 | usize::from(octet));
            at + 1 + count + len
        }
    }
}

/// A constructed BIT STRING whose segments hold the bits of DER `contents`,
/// with the unused bits of the last octet set to ones.
fn bit_string_segments(contents: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let unused = contents[0];
    let mut data = contents[1..].to_vec();
    if let Some(last) = data.last_mut() {
        *last |= (1u8 << unused) - 1;
    }
    let mut segments = Vec::new();
    let mut rest = &data[..];
    loop {
        let keep_last = usize::from(unused != 0);
        let take = rng.below(rest.len() - keep_last.min(rest.len()) + 1);
        let last = take == rest.len();
        let mut segment = vec![if last { unused } else { 0 }];
        segment.extend_from_slice(&rest[..take]);
        segments.extend(ber_element(&[0x03], &segment, rng));
        rest = &rest[take..];
        if last {
            break;
        }
    }
    ber_element(&[0x23], &segments, rng)
}

/// Whether `der` is a series of DER elements as the reader sees their
/// identifiers, lengths, and nesting.
fn structurally_der(der: &[u8]) -> bool {
    fn walk(reader: &mut Reader<'_>) -> Result<(), Error> {
        while let Some(tag) = reader.peek_tag()? {
            if tag.is_constructed() {
                walk(&mut reader.read_constructed(tag)?)?;
            } else {
                reader.read_element()?;
            }
        }
        Ok(())
    }
    walk(&mut Reader::new(der)).is_ok()
}

#[test]
fn ber_to_der_leaves_every_fixture_as_it_is() {
    let fixtures = fixtures();
    let mut failures = Vec::new();
    let mut values = 0;
    for (name, der) in &fixtures {
        let mut pending = vec![der.as_slice()];
        if let Ok((_, walk)) = rewrite(der, Sets::Keep) {
            pending.extend(walk.encapsulated);
        }
        for value in pending {
            if !structurally_der(value) || !split_der(value).2.is_empty() {
                continue;
            }
            values += 1;
            if ber_to_der(value, &[], BER_LIMIT)
                .as_deref()
                .map(Vec::as_slice)
                != Ok(value)
            {
                failures.push(format!("{name}: a DER value changed"));
            }
        }
    }
    println!(
        "ber_to_der: {} fixtures, {values} DER values unchanged",
        fixtures.len()
    );
    assert_eq!(failures, Vec::<String>::new());
}

#[test]
fn ber_encodings_of_every_fixture_turn_back_into_the_fixture() {
    let fixtures = fixtures();
    let mut rng = SplitMix64(0x6265_722d_6465_7200);
    let (mut encodings, mut changed, mut mutated, mut accepted) = (0, 0, 0, 0);
    let mut failures = Vec::new();
    for (name, der) in &fixtures {
        for round in 0..200 {
            let ber = to_ber(der, &mut rng);
            encodings += 1;
            changed += usize::from(ber != *der);
            match ber_to_der(&ber, &[], BER_LIMIT) {
                Ok(out) if out.as_slice() == der.as_slice() => {}
                Ok(_) => failures.push(format!("{name} round {round}: other DER")),
                Err(err) => failures.push(format!("{name} round {round}: {err}")),
            }
            for _ in 0..5 {
                let mut input = ber.clone();
                if rng.below(2) == 0 {
                    let bit = rng.below(input.len() * 8);
                    input[bit / 8] ^= 1 << (bit % 8);
                } else {
                    input.truncate(rng.below(input.len()));
                }
                mutated += 1;
                match catch_unwind(AssertUnwindSafe(|| ber_to_der(&input, &[], BER_LIMIT))) {
                    Err(_) => failures.push(format!("{name} round {round}: panicked")),
                    Ok(Ok(out)) if !structurally_der(&out) => {
                        failures.push(format!("{name} round {round}: output is not DER"))
                    }
                    Ok(Ok(_)) => accepted += 1,
                    Ok(Err(_)) => {}
                }
            }
        }
    }
    println!(
        "ber_to_der: {encodings} BER encodings of {} fixtures ({changed} not DER), {mutated} mutated, {accepted} of those accepted",
        fixtures.len()
    );
    assert_eq!(failures, Vec::<String>::new());
}
