//! `ber_to_der`: each BER form X.690 section 8 allows and DER does not,
//! rewritten to the DER of the same value, and each input that is not BER
//! refused.

use oxi_ssl_asn1::{Error, Reader, Tag, ber_to_der};

const LIMIT: usize = 1 << 16;

fn der(ber: &[u8]) -> Result<Vec<u8>, Error> {
    ber_to_der(ber, &[], LIMIT).map(|der| der.to_vec())
}

/// OneAsymmetricKey's IMPLICIT components (RFC 5958 section 2).
const ONE_ASYMMETRIC_KEY: [(u32, Tag); 2] = [(0, Tag::SET), (1, Tag::BIT_STRING)];

mod lengths {
    use super::*;

    #[test]
    fn der_passes_through_unchanged() {
        let input = [0x30, 0x06, 0x02, 0x01, 0x05, 0x04, 0x01, 0xaa];
        assert_eq!(der(&input), Ok(input.to_vec()));
    }

    #[test]
    fn length_wider_than_usize_is_refused() {
        let mut input = vec![0x04, 0x89, 0x01];
        input.extend([0x00; 7]);
        input.extend([0x01, 0xaa]);
        assert_eq!(der(&input), Err(Error::Truncated));
    }

    #[test]
    fn long_form_below_128_becomes_the_short_form() {
        assert_eq!(
            der(&[0x30, 0x81, 0x03, 0x02, 0x01, 0x05]),
            Ok(vec![0x30, 0x03, 0x02, 0x01, 0x05])
        );
    }

    #[test]
    fn leading_zero_length_octets_are_dropped() {
        assert_eq!(
            der(&[0x04, 0x84, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb]),
            Ok(vec![0x04, 0x02, 0xaa, 0xbb])
        );
    }

    #[test]
    fn more_zero_octets_than_a_usize_holds_are_read() {
        let mut input = vec![0x04, 0x8a];
        input.extend_from_slice(&[0; 9]);
        input.extend_from_slice(&[0x01, 0xcc]);
        assert_eq!(der(&input), Ok(vec![0x04, 0x01, 0xcc]));
    }

    #[test]
    fn indefinite_lengths_become_definite_at_every_level() {
        let input = [
            0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            der(&input),
            Ok(vec![0x30, 0x07, 0x30, 0x03, 0x02, 0x01, 0x05, 0x05, 0x00])
        );
    }

    #[test]
    fn a_length_that_grows_takes_its_minimal_form() {
        // 200 bytes of contents behind an indefinite length need 0x81 0xc8.
        let mut input = vec![0x30, 0x80, 0x04, 0x81, 0xc5];
        input.extend_from_slice(&[0x11; 197]);
        input.extend_from_slice(&[0x00, 0x00]);
        let mut expected = vec![0x30, 0x81, 0xc8, 0x04, 0x81, 0xc5];
        expected.extend_from_slice(&[0x11; 197]);
        assert_eq!(der(&input), Ok(expected));
    }

    #[test]
    fn indefinite_length_on_a_primitive_is_refused() {
        assert_eq!(
            der(&[0x04, 0x80, 0xaa, 0x00, 0x00]),
            Err(Error::IndefiniteLength)
        );
    }

    #[test]
    fn missing_end_of_contents_is_truncated() {
        assert_eq!(der(&[0x30, 0x80, 0x05, 0x00]), Err(Error::Truncated));
    }

    #[test]
    fn end_of_contents_outside_an_indefinite_length_is_refused() {
        assert_eq!(
            [der(&[0x00, 0x00]), der(&[0x30, 0x02, 0x00, 0x00])],
            [Err(Error::InvalidTag), Err(Error::InvalidTag)]
        );
    }

    #[test]
    fn end_of_contents_with_contents_is_refused() {
        assert_eq!(
            der(&[0x30, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00]),
            Err(Error::InvalidTag)
        );
    }

    #[test]
    fn reserved_length_octet_0xff_is_refused() {
        let mut input = vec![0x04, 0xff];
        input.resize(200, 0);
        assert_eq!(der(&input), Err(Error::Truncated));
    }

    #[test]
    fn length_past_the_end_is_truncated() {
        assert_eq!(der(&[0x04, 0x82, 0x00, 0x05, 0xaa]), Err(Error::Truncated));
    }

    #[test]
    fn bytes_after_the_element_are_refused() {
        assert_eq!(
            [
                der(&[0x05, 0x00, 0x00]),
                der(&[0x30, 0x80, 0x00, 0x00, 0x00, 0x00])
            ],
            [Err(Error::TrailingData), Err(Error::TrailingData)]
        );
    }
}

mod strings {
    use super::*;

    #[test]
    fn constructed_octet_string_segments_are_joined() {
        assert_eq!(
            der(&[
                0x24, 0x80, 0x04, 0x01, 0xaa, 0x04, 0x02, 0xbb, 0xcc, 0x00, 0x00
            ]),
            Ok(vec![0x04, 0x03, 0xaa, 0xbb, 0xcc])
        );
    }

    #[test]
    fn nested_segments_are_joined_in_order() {
        let input = [
            0x24, 0x0d, 0x04, 0x01, 0x01, 0x24, 0x80, 0x04, 0x01, 0x02, 0x00, 0x00, 0x04, 0x01,
            0x03,
        ];
        assert_eq!(der(&input), Ok(vec![0x04, 0x03, 0x01, 0x02, 0x03]));
    }

    #[test]
    fn empty_constructed_string_is_an_empty_primitive() {
        assert_eq!(der(&[0x24, 0x00]), Ok(vec![0x04, 0x00]));
    }

    #[test]
    fn character_strings_join_octet_string_segments() {
        // UTF8String "ab" in two OCTET STRING segments (X.690 8.23.3).
        assert_eq!(
            der(&[0x2c, 0x80, 0x04, 0x01, b'a', 0x04, 0x01, b'b', 0x00, 0x00]),
            Ok(vec![0x0c, 0x02, b'a', b'b'])
        );
    }

    #[test]
    fn a_segment_with_another_tag_is_refused() {
        assert_eq!(
            der(&[0x24, 0x03, 0x0c, 0x01, b'a']),
            Err(Error::UnexpectedTag {
                expected: Tag::OCTET_STRING,
                found: Tag::UTF8_STRING
            })
        );
    }

    #[test]
    fn bit_string_segments_are_joined_under_the_last_unused_count() {
        let input = [
            0x23, 0x80, 0x03, 0x03, 0x00, 0x0a, 0x3b, 0x03, 0x05, 0x04, 0x5f, 0x29, 0x1c, 0xd0,
            0x00, 0x00,
        ];
        assert_eq!(
            der(&input),
            Ok(vec![0x03, 0x07, 0x04, 0x0a, 0x3b, 0x5f, 0x29, 0x1c, 0xd0])
        );
    }

    #[test]
    fn unused_bits_are_zeroed() {
        assert_eq!(
            [
                der(&[0x03, 0x02, 0x04, 0xff]),
                der(&[0x23, 0x06, 0x03, 0x01, 0x00, 0x03, 0x01, 0x00]),
                der(&[0x23, 0x07, 0x03, 0x02, 0x00, 0xff, 0x03, 0x01, 0x00]),
                der(&[0x23, 0x07, 0x03, 0x01, 0x00, 0x03, 0x02, 0x07, 0xff]),
            ],
            [
                Ok(vec![0x03, 0x02, 0x04, 0xf0]),
                Ok(vec![0x03, 0x01, 0x00]),
                Ok(vec![0x03, 0x02, 0x00, 0xff]),
                Ok(vec![0x03, 0x02, 0x07, 0x80]),
            ]
        );
    }

    #[test]
    fn unused_bits_before_the_last_segment_are_refused() {
        assert_eq!(
            der(&[0x23, 0x08, 0x03, 0x02, 0x01, 0xfe, 0x03, 0x02, 0x00, 0xff]),
            Err(Error::InvalidBitString)
        );
    }

    #[test]
    fn bit_string_segments_that_are_not_bit_strings_are_refused() {
        assert_eq!(
            [
                der(&[0x03, 0x00]),
                der(&[0x03, 0x01, 0x01]),
                der(&[0x03, 0x02, 0x08, 0x00]),
            ],
            [
                Err(Error::InvalidBitString),
                Err(Error::InvalidBitString),
                Err(Error::InvalidBitString)
            ]
        );
    }
}

mod values {
    use super::*;

    #[test]
    fn true_becomes_0xff_and_false_stays_zero() {
        assert_eq!(
            [der(&[0x01, 0x01, 0x01]), der(&[0x01, 0x01, 0x00])],
            [Ok(vec![0x01, 0x01, 0xff]), Ok(vec![0x01, 0x01, 0x00])]
        );
    }

    #[test]
    fn boolean_of_another_length_is_refused() {
        assert_eq!(der(&[0x01, 0x02, 0x00, 0x01]), Err(Error::InvalidBoolean));
    }

    #[test]
    fn set_components_are_sorted() {
        assert_eq!(
            der(&[0x31, 0x80, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x00, 0x00]),
            Ok(vec![0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
        );
    }

    #[test]
    fn other_primitive_contents_are_copied() {
        // A UTCTime without seconds is BER; the DER reader refuses it later.
        let input = [
            0x17, 0x0b, b'2', b'3', b'0', b'1', b'0', b'1', b'1', b'2', b'0', b'0', b'Z',
        ];
        assert_eq!(der(&input), Ok(input.to_vec()));
    }

    #[test]
    fn a_constructed_form_of_a_primitive_type_is_refused() {
        assert_eq!(
            [der(&[0x22, 0x03, 0x02, 0x01, 0x05]), der(&[0x10, 0x00])],
            [Err(Error::InvalidTag), Err(Error::InvalidTag)]
        );
    }
}

mod implicit {
    use super::*;

    /// Ed25519 OneAsymmetricKey v2 whose `[1]` public key comes constructed
    /// (`a1`), as the PKCS#8 review's case c14 sends it.
    fn constructed_public_key(public: &[u8]) -> Vec<u8> {
        let mut bit_string = vec![0x03, 0x21, 0x00];
        bit_string.extend_from_slice(public);
        let mut body = vec![
            0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ];
        body.extend_from_slice(&[0x07; 32]);
        body.extend_from_slice(&[0xa1, 0x23]);
        body.extend_from_slice(&bit_string);
        [&[0x30, body.len() as u8][..], &body].concat()
    }

    #[test]
    fn a_named_tag_is_read_as_its_universal_type() {
        let input = constructed_public_key(&[0x5a; 32]);
        let output = ber_to_der(&input, &ONE_ASYMMETRIC_KEY, LIMIT).map(|der| der.to_vec());
        let mut expected = input.clone();
        expected[1] -= 2;
        let at = expected.len() - 37;
        expected.splice(at..at + 4, [0x81, 0x21]);
        assert_eq!(output, Ok(expected));
    }

    #[test]
    fn without_the_name_a_constructed_tag_is_a_wrapper() {
        let input = constructed_public_key(&[0x5a; 32]);
        assert_eq!(der(&input), Ok(input));
    }

    #[test]
    fn names_apply_only_to_the_outermost_components() {
        let input = [0x30, 0x07, 0x30, 0x05, 0xa1, 0x03, 0x03, 0x01, 0x00];
        assert_eq!(
            ber_to_der(&input, &ONE_ASYMMETRIC_KEY, LIMIT).map(|der| der.to_vec()),
            Ok(input.to_vec())
        );
    }

    #[test]
    fn a_named_set_is_sorted_and_stays_constructed() {
        let input = [0x30, 0x08, 0xa0, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
        assert_eq!(
            ber_to_der(&input, &ONE_ASYMMETRIC_KEY, LIMIT).map(|der| der.to_vec()),
            Ok(vec![
                0x30, 0x08, 0xa0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02
            ])
        );
    }

    #[test]
    fn a_named_type_keeps_its_form_rules() {
        assert_eq!(
            ber_to_der(&[0x30, 0x02, 0x80, 0x00], &ONE_ASYMMETRIC_KEY, LIMIT),
            Err(Error::InvalidTag)
        );
    }
}

mod limits {
    use super::*;

    fn nested(levels: usize) -> Vec<u8> {
        let mut input = Vec::new();
        for _ in 0..levels {
            input.extend_from_slice(&[0x30, 0x80]);
        }
        input.extend_from_slice(&[0x05, 0x00]);
        for _ in 0..levels {
            input.extend_from_slice(&[0x00, 0x00]);
        }
        input
    }

    #[test]
    fn nesting_stops_where_the_reader_stops() {
        let deepest = der(&nested(Reader::MAX_DEPTH)).expect("64 levels");
        let mut reader = Reader::new(&deepest);
        for _ in 0..Reader::MAX_DEPTH {
            reader = reader.read_sequence().expect("SEQUENCE");
        }
        assert_eq!(
            (
                reader.read::<oxi_ssl_asn1::Null>().is_ok(),
                der(&nested(Reader::MAX_DEPTH + 1))
            ),
            (true, Err(Error::NestingLimit))
        );
    }

    #[test]
    fn nested_string_segments_count_toward_the_limit() {
        let mut input = Vec::new();
        for _ in 0..=Reader::MAX_DEPTH {
            input.extend_from_slice(&[0x24, 0x80]);
        }
        for _ in 0..=Reader::MAX_DEPTH {
            input.extend_from_slice(&[0x00, 0x00]);
        }
        assert_eq!(der(&input), Err(Error::NestingLimit));
    }

    #[test]
    fn a_million_levels_stop_at_the_limit() {
        assert_eq!(der(&nested(1_000_000)), Err(Error::NestingLimit));
    }

    #[test]
    fn output_past_the_limit_is_refused() {
        let input = [0x30, 0x80, 0x04, 0x02, 0xaa, 0xbb, 0x00, 0x00];
        assert_eq!(
            [
                ber_to_der(&input, &[], 6).map(|der| der.len()),
                ber_to_der(&input, &[], 5).map(|der| der.len()),
            ],
            [Ok(6), Err(Error::TooLarge)]
        );
    }

    #[test]
    fn the_measured_size_is_exact_for_long_tags_and_lengths() {
        let with_contents = |header: &[u8], len: usize| {
            let mut input = header.to_vec();
            input.extend(core::iter::repeat_n(0x5a, len));
            input
        };
        let mut segmented = vec![0x24, 0x80, 0x04, 0x81, 0x80];
        segmented.extend([0x5a; 128]);
        segmented.extend([0x00, 0x00]);
        let inputs = [
            vec![0x9f, 0x1f, 0x00],
            vec![0xbf, 0x64, 0x80, 0x00, 0x00],
            vec![0xbf, 0x81, 0x48, 0x80, 0x00, 0x00],
            with_contents(&[0x04, 0x81, 0x7f], 127),
            with_contents(&[0x04, 0x82, 0x00, 0x80], 128),
            segmented,
            with_contents(&[0x04, 0x84, 0x00, 0x00, 0x00, 0xff], 255),
            with_contents(&[0x04, 0x82, 0x01, 0x00], 256),
        ];
        let failures: Vec<String> = inputs
            .iter()
            .filter_map(|input| {
                let output = ber_to_der(input, &[], LIMIT).ok()?;
                let len = output.len();
                let exact = output.capacity() == len
                    && ber_to_der(input, &[], len).is_ok()
                    && ber_to_der(input, &[], len - 1) == Err(Error::TooLarge);
                (!exact).then(|| format!("{:02x?}: {len} bytes", &input[..3]))
            })
            .collect();
        assert_eq!(failures, Vec::<String>::new());
        assert_eq!(
            inputs.iter().filter(|input| der(input).is_ok()).count(),
            inputs.len()
        );
    }

    #[test]
    fn output_is_allocated_once_at_its_exact_size() {
        let mut input = vec![0x31, 0x80];
        for value in (0..40u8).rev() {
            input.extend_from_slice(&[0x24, 0x80, 0x04, 0x01, value, 0x04, 0x00, 0x00, 0x00]);
        }
        input.extend_from_slice(&[0x00, 0x00]);
        let output = ber_to_der(&input, &[], LIMIT).expect("valid BER");
        assert_eq!((output.capacity(), output.len()), (122, 122));
    }
}
