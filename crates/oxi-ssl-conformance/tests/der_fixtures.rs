//! DER tests over the oracle fixtures in `vectors/oracle-der/`, which
//! `scripts/der-fixtures.sh` generates with `openssl`:
//!
//! - every fixture, and every DER that an OCTET STRING or BIT STRING inside
//!   it carries, round-trips through `Reader` and `Writer` byte for byte;
//! - more than 100,000 mutated fixtures never panic the reader, and every
//!   mutated input that the reader accepts is canonical DER;
//! - 10,000 nested SEQUENCEs stop at the nesting limit.

#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use oxi_ssl::asn1::{
    BitString, Error, GeneralizedTime, Ia5String, Integer, Null, ObjectIdentifier, OctetString,
    PrintableString, Reader, Tag, UtcTime, Utf8String, Writer,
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
