//! `Reader::read_set_of`, which holds a SET OF to the DER order of X.690
//! 11.6, and `Reader::encapsulated`, which keeps the nesting depth across
//! DER held inside an OCTET STRING or BIT STRING.

use oxi_ssl_asn1::{BitString, Error, OctetString, Reader, Tag, Writer};

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    assert!(contents.len() < 0x80, "short form only");
    let mut out = vec![tag, contents.len() as u8];
    out.extend_from_slice(contents);
    out
}

fn set(components: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &components.concat())
}

/// Every component of a SET OF read through `read_set_of`, as encodings.
fn components(der: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut outer = Reader::new(der);
    let mut set = outer.read_set_of()?;
    outer.finish()?;
    let mut out = Vec::new();
    while !set.is_empty() {
        let element = set.read_element()?;
        out.push(tlv(
            u8::try_from(element.tag().number()).expect("small tag")
                | if element.tag().is_constructed() {
                    0x20
                } else {
                    0
                },
            element.contents(),
        ));
    }
    Ok(out)
}

mod read_set_of {
    use super::*;

    #[test]
    fn ascending_components_read_in_order() {
        let (one, two) = (tlv(0x02, &[1]), tlv(0x02, &[2]));
        assert_eq!(components(&set(&[&one, &two])), Ok(vec![one, two]));
    }

    #[test]
    fn descending_components_are_refused() {
        let (one, two) = (tlv(0x02, &[1]), tlv(0x02, &[2]));
        assert_eq!(components(&set(&[&two, &one])), Err(Error::UnsortedSetOf));
    }

    #[test]
    fn equal_components_may_repeat() {
        let one = tlv(0x02, &[1]);
        assert_eq!(
            components(&set(&[&one, &one, &one])),
            Ok(vec![one.clone(), one.clone(), one])
        );
    }

    #[test]
    fn empty_set_of_reads() {
        assert_eq!(components(&set(&[])), Ok(vec![]));
    }

    /// The length octet decides before the contents do: `02 01 ff` sorts
    /// below `02 02 00 80` though its contents start higher.
    #[test]
    fn order_compares_whole_encodings_not_contents() {
        let (short, long) = (tlv(0x02, &[0xff]), tlv(0x02, &[0x00, 0x80]));
        assert_eq!(
            components(&set(&[&short, &long])),
            Ok(vec![short.clone(), long.clone()])
        );
        assert_eq!(
            components(&set(&[&long, &short])),
            Err(Error::UnsortedSetOf)
        );
    }

    /// The two attributes of a multi-valued RDN, as RFC 5280 names hold
    /// them, in the order the writer's `set_of` gives and in the other.
    #[test]
    fn unsorted_multi_valued_rdn_is_refused() {
        let common_name = tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"a")].concat(),
        );
        let organization = tlv(
            0x30,
            &[tlv(0x06, &[0x55, 0x04, 0x0a]), tlv(0x0c, b"b")].concat(),
        );
        assert!(components(&set(&[&common_name, &organization])).is_ok());
        assert_eq!(
            components(&set(&[&organization, &common_name])),
            Err(Error::UnsortedSetOf)
        );
    }

    #[test]
    fn unsorted_component_after_sorted_ones_is_refused() {
        let (one, two, three) = (tlv(0x02, &[1]), tlv(0x02, &[2]), tlv(0x02, &[3]));
        assert_eq!(
            components(&set(&[&one, &three, &two])),
            Err(Error::UnsortedSetOf)
        );
    }

    #[test]
    fn failed_read_leaves_the_cursor_on_the_set() {
        let unsorted = set(&[&tlv(0x02, &[2]), &tlv(0x02, &[1])]);
        let mut reader = Reader::new(&unsorted);
        assert_eq!(reader.read_set_of().err(), Some(Error::UnsortedSetOf));
        assert!(reader.read_set().is_ok());
        assert!(reader.finish().is_ok());
    }

    #[test]
    fn truncated_component_is_refused() {
        let der = [0x31, 0x03, 0x02, 0x02, 0x01];
        assert_eq!(components(&der), Err(Error::Truncated));
    }

    #[test]
    fn sequence_tag_is_unexpected() {
        let der = tlv(0x30, &tlv(0x02, &[1]));
        assert_eq!(
            components(&der),
            Err(Error::UnexpectedTag {
                expected: Tag::SET,
                found: Tag::SEQUENCE,
            })
        );
    }

    /// Whatever order the writer's `set_of` is given, the reader takes
    /// what it writes.
    #[test]
    fn writer_set_of_output_reads_back() {
        let values: [&[u8]; 6] = [b"zz", b"a", b"", b"zz", b"mmm", b"b"];
        let mut writer = Writer::new();
        writer.set_of(|w| {
            for value in values {
                w.write(&OctetString::new(value));
            }
        });
        let der = writer.into_vec();
        let read = components(&der).expect("sorted");
        assert_eq!(read.len(), values.len());
    }
}

mod encapsulated {
    use super::*;

    /// `levels` OCTET STRINGs, each holding the next, around an empty one.
    fn nested_octet_strings(levels: usize) -> Vec<u8> {
        let mut der = vec![0x04, 0x00];
        for _ in 0..levels {
            let mut writer = Writer::new();
            writer.write(&OctetString::new(&der));
            der = writer.into_vec();
        }
        der
    }

    /// How many hops a reader at `start` takes through nested OCTET
    /// STRINGs before it stops, and the error that stops it.
    fn hops(mut reader: Reader<'_>) -> (usize, Error) {
        let mut count = 0;
        loop {
            let inner: OctetString = match reader.read() {
                Ok(inner) => inner,
                Err(error) => return (count, error),
            };
            reader = match reader.encapsulated(inner.as_bytes()) {
                Ok(next) => next,
                Err(error) => return (count, error),
            };
            count += 1;
        }
    }

    #[test]
    fn reads_the_element_inside() {
        let der = [0x04, 0x03, 0x02, 0x01, 0x05];
        let mut outer = Reader::new(&der);
        let wrapped: OctetString = outer.read().expect("OCTET STRING");
        let mut inner = outer.encapsulated(wrapped.as_bytes()).expect("depth");
        assert_eq!(inner.read::<u64>(), Ok(5));
        assert_eq!(inner.finish(), Ok(()));
    }

    #[test]
    fn nested_encapsulation_stops_at_max_depth() {
        let der = nested_octet_strings(Reader::MAX_DEPTH + 10);
        assert_eq!(
            hops(Reader::new(&der)),
            (Reader::MAX_DEPTH, Error::NestingLimit)
        );
    }

    #[test]
    fn nesting_within_the_limit_reads_to_the_end() {
        let der = nested_octet_strings(Reader::MAX_DEPTH - 1);
        let (count, error) = hops(Reader::new(&der));
        assert_eq!((count, error), (Reader::MAX_DEPTH, Error::Truncated));
    }

    /// Constructed elements and encapsulation draw on one depth budget: a
    /// reader inside 60 SEQUENCEs has four hops left.
    #[test]
    fn depth_from_sequences_carries_into_encapsulation() {
        let mut der = nested_octet_strings(10);
        for _ in 0..60 {
            let element = Reader::new(&der).read_element().expect("one element");
            let mut writer = Writer::new();
            writer.sequence(|w| w.element(element.tag(), element.contents()));
            der = writer.into_vec();
        }
        let mut reader = Reader::new(&der);
        for _ in 0..60 {
            reader = reader.read_sequence().expect("within the limit");
        }
        assert_eq!(hops(reader), (Reader::MAX_DEPTH - 60, Error::NestingLimit));
    }

    #[test]
    fn bit_string_contents_read_one_level_deeper() {
        let der = [0x03, 0x04, 0x00, 0x02, 0x01, 0x07];
        let mut outer = Reader::new(&der);
        let bits: BitString = outer.read().expect("BIT STRING");
        let mut inner = outer.encapsulated(bits.as_bytes()).expect("depth");
        assert_eq!(inner.read::<u64>(), Ok(7));
    }

    #[test]
    fn reader_at_max_depth_refuses() {
        let der = nested_octet_strings(Reader::MAX_DEPTH);
        let mut reader = Reader::new(&der);
        for _ in 0..Reader::MAX_DEPTH {
            let inner: OctetString = reader.read().expect("OCTET STRING");
            reader = reader.encapsulated(inner.as_bytes()).expect("within");
        }
        assert_eq!(reader.encapsulated(&[]).err(), Some(Error::NestingLimit));
    }
}
