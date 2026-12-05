//! One test per DER rule in X.690 sections 8, 10, and 11 that the reader
//! enforces, each with the input that breaks it.

use oxi_ssl_asn1::{
    BitString, Class, DateTime, Error, GeneralizedTime, Ia5String, Integer, Null, OctetString,
    Primitive, PrintableString, Reader, Tag, UtcTime, Utf8String, Writer,
};

fn read_one<'a, T: Primitive<'a>>(der: &'a [u8]) -> Result<T, Error> {
    let mut reader = Reader::new(der);
    let value = reader.read::<T>()?;
    reader.finish()?;
    Ok(value)
}

fn octets(tag: u8, length: &[u8], contents_len: usize) -> Vec<u8> {
    let mut der = vec![tag];
    der.extend_from_slice(length);
    der.resize(der.len() + contents_len, 0x5a);
    der
}

mod length {
    use super::*;

    #[test]
    fn short_form_reads_contents() {
        let der = [0x04, 0x02, 0xaa, 0xbb];
        assert_eq!(
            read_one::<OctetString>(&der).map(|s| s.as_bytes()),
            Ok(&[0xaa, 0xbb][..])
        );
    }

    #[test]
    fn long_form_reads_128() {
        let der = octets(0x04, &[0x81, 0x80], 128);
        assert_eq!(
            read_one::<OctetString>(&der).map(|s| s.as_bytes().len()),
            Ok(128)
        );
    }

    #[test]
    fn long_form_below_128_is_non_minimal() {
        let der = octets(0x04, &[0x81, 0x7f], 127);
        assert_eq!(read_one::<OctetString>(&der), Err(Error::NonMinimalLength));
    }

    #[test]
    fn leading_zero_length_octet_is_non_minimal() {
        let der = octets(0x04, &[0x82, 0x00, 0x80], 128);
        assert_eq!(read_one::<OctetString>(&der), Err(Error::NonMinimalLength));
    }

    #[test]
    fn indefinite_length_is_rejected() {
        let der = [0x30, 0x80, 0x05, 0x00, 0x00, 0x00];
        assert_eq!(
            Reader::new(&der).read_sequence().err(),
            Some(Error::IndefiniteLength)
        );
    }

    #[test]
    fn length_past_end_is_truncated() {
        assert_eq!(
            read_one::<OctetString>(&[0x04, 0x05, 0x01, 0x02]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn missing_length_octets_are_truncated() {
        assert_eq!(
            read_one::<OctetString>(&[0x04, 0x82, 0x01]),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn missing_length_is_truncated() {
        assert_eq!(read_one::<OctetString>(&[0x04]), Err(Error::Truncated));
    }

    #[test]
    fn length_wider_than_usize_is_truncated() {
        let der = [0x04, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_one::<OctetString>(&der), Err(Error::Truncated));
    }

    #[test]
    fn reserved_length_octet_0xff_is_rejected() {
        let mut der = vec![0x04, 0xff];
        der.resize(200, 0x01);
        assert_eq!(read_one::<OctetString>(&der), Err(Error::Truncated));
    }
}

mod tag {
    use super::*;

    #[test]
    fn high_tag_number_form_reads_128() {
        let der = [0x9f, 0x81, 0x00, 0x00];
        assert_eq!(
            Reader::new(&der).read_element().map(|e| e.tag()),
            Ok(Tag::context(128))
        );
    }

    #[test]
    fn high_tag_number_form_reads_u32_max() {
        let der = [0x9f, 0x8f, 0xff, 0xff, 0xff, 0x7f, 0x00];
        assert_eq!(
            Reader::new(&der).read_element().map(|e| e.tag()),
            Ok(Tag::context(u32::MAX))
        );
    }

    #[test]
    fn high_tag_number_form_below_31_is_invalid() {
        let der = [0x9f, 0x1e, 0x00];
        assert_eq!(Reader::new(&der).read_element(), Err(Error::InvalidTag));
    }

    #[test]
    fn leading_0x80_in_tag_number_is_invalid() {
        let der = [0x9f, 0x80, 0x81, 0x00, 0x00];
        assert_eq!(Reader::new(&der).read_element(), Err(Error::InvalidTag));
    }

    #[test]
    fn tag_number_above_u32_max_is_invalid() {
        let der = [0x9f, 0x90, 0x80, 0x80, 0x80, 0x00, 0x00];
        assert_eq!(Reader::new(&der).read_element(), Err(Error::InvalidTag));
    }

    #[test]
    fn tag_number_that_wraps_to_31_is_invalid() {
        // 2^32 + 31: without the overflow check it would read as tag [31].
        let der = [0x9f, 0x90, 0x80, 0x80, 0x80, 0x1f, 0x00];
        assert_eq!(Reader::new(&der).read_element(), Err(Error::InvalidTag));
    }

    #[test]
    fn unterminated_tag_number_is_truncated() {
        assert_eq!(
            Reader::new(&[0x9f, 0x81]).read_element(),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn universal_zero_is_invalid() {
        assert_eq!(
            Reader::new(&[0x00, 0x00]).read_element(),
            Err(Error::InvalidTag)
        );
    }

    #[test]
    fn constructed_octet_string_is_invalid() {
        let der = [0x24, 0x03, 0x04, 0x01, 0x00];
        assert_eq!(Reader::new(&der).read_element(), Err(Error::InvalidTag));
    }

    #[test]
    fn reserved_universal_15_is_invalid() {
        assert_eq!(
            Reader::new(&[0x0f, 0x00]).read_element(),
            Err(Error::InvalidTag)
        );
    }

    #[test]
    fn primitive_universal_types_refuse_the_constructed_form() {
        // ObjectDescriptor (7), TIME (14), DATE to DURATION (31 to 34), and
        // the two internationalized identifiers (35, 36).
        let constructed = [
            vec![0x27, 0x00],
            vec![0x2e, 0x00],
            vec![0x3f, 0x1f, 0x00],
            vec![0x3f, 0x22, 0x00],
            vec![0x3f, 0x23, 0x00],
            vec![0x3f, 0x24, 0x00],
        ];
        let errors: Vec<Result<Tag, Error>> = constructed
            .iter()
            .map(|der| Reader::new(der).read_element().map(|e| e.tag()))
            .collect();
        assert_eq!(errors, vec![Err(Error::InvalidTag); 6]);
        let primitive = [[0x07, 0x00], [0x0e, 0x00]];
        let tags: Vec<Result<u32, Error>> = primitive
            .iter()
            .map(|der| Reader::new(der).read_element().map(|e| e.tag().number()))
            .collect();
        assert_eq!(tags, [Ok(7), Ok(14)]);
    }

    #[test]
    fn primitive_sequence_is_invalid() {
        assert_eq!(
            Reader::new(&[0x10, 0x00]).read_element(),
            Err(Error::InvalidTag)
        );
    }

    #[test]
    fn other_tag_reports_expected_and_found() {
        assert_eq!(
            read_one::<bool>(&[0x02, 0x01, 0x00]),
            Err(Error::UnexpectedTag {
                expected: Tag::BOOLEAN,
                found: Tag::INTEGER
            })
        );
    }

    #[test]
    fn empty_input_is_truncated() {
        assert_eq!(read_one::<bool>(&[]), Err(Error::Truncated));
    }
}

mod boolean {
    use super::*;

    #[test]
    fn ff_is_true() {
        assert_eq!(read_one::<bool>(&[0x01, 0x01, 0xff]), Ok(true));
    }

    #[test]
    fn zero_is_false() {
        assert_eq!(read_one::<bool>(&[0x01, 0x01, 0x00]), Ok(false));
    }

    #[test]
    fn other_nonzero_octet_is_invalid() {
        assert_eq!(
            read_one::<bool>(&[0x01, 0x01, 0x01]),
            Err(Error::InvalidBoolean)
        );
    }

    #[test]
    fn two_octets_are_invalid() {
        assert_eq!(
            read_one::<bool>(&[0x01, 0x02, 0x00, 0xff]),
            Err(Error::InvalidBoolean)
        );
    }

    #[test]
    fn empty_contents_are_invalid() {
        assert_eq!(read_one::<bool>(&[0x01, 0x00]), Err(Error::InvalidBoolean));
    }
}

mod integer {
    use super::*;

    #[test]
    fn zero_reads() {
        assert_eq!(
            read_one::<Integer>(&[0x02, 0x01, 0x00]).map(|i| i.as_bytes()),
            Ok(&[0x00][..])
        );
    }

    #[test]
    fn leading_zero_before_high_bit_is_minimal() {
        assert_eq!(
            read_one::<Integer>(&[0x02, 0x02, 0x00, 0x80]).map(|i| i.as_bytes()),
            Ok(&[0x00, 0x80][..])
        );
    }

    #[test]
    fn redundant_leading_zero_is_invalid() {
        assert_eq!(
            read_one::<Integer>(&[0x02, 0x02, 0x00, 0x7f]),
            Err(Error::InvalidInteger)
        );
    }

    #[test]
    fn redundant_leading_octet_is_invalid_in_longer_integers() {
        assert_eq!(
            [
                read_one::<Integer>(&[0x02, 0x03, 0xff, 0x80, 0x00]),
                read_one::<Integer>(&[0x02, 0x03, 0x00, 0x7f, 0x00]),
            ],
            [Err(Error::InvalidInteger), Err(Error::InvalidInteger)]
        );
    }

    #[test]
    fn redundant_leading_ff_is_invalid() {
        assert_eq!(
            read_one::<Integer>(&[0x02, 0x02, 0xff, 0x80]),
            Err(Error::InvalidInteger)
        );
    }

    #[test]
    fn leading_ff_before_clear_high_bit_is_minimal() {
        assert_eq!(
            read_one::<Integer>(&[0x02, 0x02, 0xff, 0x7f]).map(|i| i.is_negative()),
            Ok(true)
        );
    }

    #[test]
    fn empty_contents_are_invalid() {
        assert_eq!(
            read_one::<Integer>(&[0x02, 0x00]),
            Err(Error::InvalidInteger)
        );
    }

    #[test]
    fn u64_reads_u64_max() {
        let der = [
            0x02, 0x09, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(read_one::<u64>(&der), Ok(u64::MAX));
    }

    #[test]
    fn u64_rejects_two_to_the_64() {
        let der = [0x02, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_one::<u64>(&der), Err(Error::IntegerOverflow));
    }

    #[test]
    fn u64_rejects_negative() {
        assert_eq!(
            read_one::<u64>(&[0x02, 0x01, 0xff]),
            Err(Error::IntegerOverflow)
        );
    }

    #[test]
    fn u64_applies_minimal_rule() {
        assert_eq!(
            read_one::<u64>(&[0x02, 0x02, 0x00, 0x01]),
            Err(Error::InvalidInteger)
        );
    }
}

mod bit_string {
    use super::*;

    #[test]
    fn whole_bytes_read() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x02, 0x00, 0xa5]),
            BitString::new(0, &[0xa5])
        );
    }

    #[test]
    fn unused_bits_set_to_zero_read() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x02, 0x04, 0xf0]).map(|b| b.unused_bits()),
            Ok(4)
        );
    }

    #[test]
    fn unused_bit_set_to_one_is_invalid() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x02, 0x04, 0xf8]),
            Err(Error::InvalidBitString)
        );
    }

    #[test]
    fn more_than_seven_unused_bits_are_invalid() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x02, 0x08, 0x00]),
            Err(Error::InvalidBitString)
        );
    }

    #[test]
    fn unused_bits_without_data_are_invalid() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x01, 0x01]),
            Err(Error::InvalidBitString)
        );
    }

    #[test]
    fn empty_bit_string_reads() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x01, 0x00]).map(|b| b.as_bytes().len()),
            Ok(0)
        );
    }

    #[test]
    fn empty_contents_are_invalid() {
        assert_eq!(
            read_one::<BitString>(&[0x03, 0x00]),
            Err(Error::InvalidBitString)
        );
    }
}

mod null {
    use super::*;

    #[test]
    fn empty_contents_read() {
        assert_eq!(read_one::<Null>(&[0x05, 0x00]), Ok(Null));
    }

    #[test]
    fn contents_are_invalid() {
        assert_eq!(
            read_one::<Null>(&[0x05, 0x01, 0x00]),
            Err(Error::InvalidNull)
        );
    }
}

mod string {
    use super::*;

    #[test]
    fn utf8_string_reads_multibyte_text() {
        assert_eq!(
            read_one::<Utf8String>(&[0x0c, 0x02, 0xc3, 0xa9]).map(|s| s.as_str()),
            Ok("\u{e9}")
        );
    }

    #[test]
    fn utf8_string_rejects_broken_utf8() {
        assert_eq!(
            read_one::<Utf8String>(&[0x0c, 0x01, 0xc3]),
            Err(Error::InvalidString)
        );
    }

    #[test]
    fn printable_string_reads_every_allowed_punctuation_mark() {
        let text = b"Az09 '()+,-./:=?";
        let mut der = vec![0x13, text.len() as u8];
        der.extend_from_slice(text);
        assert_eq!(
            read_one::<PrintableString>(&der).map(|s| s.as_str()),
            Ok("Az09 '()+,-./:=?")
        );
    }

    #[test]
    fn printable_string_accepts_exactly_the_x680_table_10_set() {
        const TABLE_10: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";
        let accepted: Vec<u8> = (0..=255u8)
            .filter(|&byte| read_one::<PrintableString>(&[0x13, 0x01, byte]).is_ok())
            .collect();
        let mut expected = TABLE_10.to_vec();
        expected.sort_unstable();
        assert_eq!(accepted, expected);
    }

    #[test]
    fn printable_string_rejects_asterisk() {
        assert_eq!(
            read_one::<PrintableString>(&[0x13, 0x01, b'*']),
            Err(Error::InvalidString)
        );
    }

    #[test]
    fn printable_string_rejects_at_sign() {
        assert_eq!(
            read_one::<PrintableString>(&[0x13, 0x01, b'@']),
            Err(Error::InvalidString)
        );
    }

    #[test]
    fn ia5_string_reads_ascii() {
        assert_eq!(
            read_one::<Ia5String>(&[0x16, 0x03, b'a', b'@', b'b']).map(|s| s.as_str()),
            Ok("a@b")
        );
    }

    #[test]
    fn ia5_string_rejects_high_octet() {
        assert_eq!(
            read_one::<Ia5String>(&[0x16, 0x02, 0xc3, 0xa9]),
            Err(Error::InvalidString)
        );
    }
}

mod time {
    use super::*;

    fn utc(text: &str) -> Result<UtcTime, Error> {
        let mut der = vec![0x17, text.len() as u8];
        der.extend_from_slice(text.as_bytes());
        read_one(&der)
    }

    fn generalized(text: &str) -> Result<GeneralizedTime, Error> {
        let mut der = vec![0x18, text.len() as u8];
        der.extend_from_slice(text.as_bytes());
        read_one(&der)
    }

    fn date_time(fields: (u16, u8, u8, u8, u8, u8)) -> DateTime {
        let (year, month, day, hour, minute, second) = fields;
        DateTime::new(year, month, day, hour, minute, second).unwrap()
    }

    #[test]
    fn utc_time_below_50_is_in_the_2000s() {
        assert_eq!(
            utc("491231235959Z").map(|t| t.date_time()),
            Ok(date_time((2049, 12, 31, 23, 59, 59)))
        );
    }

    #[test]
    fn utc_time_from_50_is_in_the_1900s() {
        assert_eq!(
            utc("500101000000Z").map(|t| t.date_time()),
            Ok(date_time((1950, 1, 1, 0, 0, 0)))
        );
    }

    #[test]
    fn utc_time_without_seconds_is_invalid() {
        assert_eq!(utc("2301011200Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn utc_time_with_offset_is_invalid() {
        assert_eq!(utc("230101120000+0000"), Err(Error::InvalidTime));
    }

    #[test]
    fn utc_time_without_z_is_invalid() {
        assert_eq!(utc("230101120000"), Err(Error::InvalidTime));
    }

    #[test]
    fn utc_time_rejects_year_2050() {
        assert_eq!(
            UtcTime::new(date_time((2050, 1, 1, 0, 0, 0))),
            Err(Error::InvalidTime)
        );
    }

    #[test]
    fn generalized_time_reads() {
        assert_eq!(
            generalized("20501231235959Z").map(|t| t.date_time()),
            Ok(date_time((2050, 12, 31, 23, 59, 59)))
        );
    }

    #[test]
    fn generalized_time_with_fractional_seconds_is_invalid() {
        assert_eq!(generalized("20231231235959.5Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn generalized_time_without_z_is_invalid() {
        assert_eq!(generalized("20231231235959"), Err(Error::InvalidTime));
    }

    #[test]
    fn generalized_time_without_seconds_is_invalid() {
        assert_eq!(generalized("202312312359Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn non_digit_is_invalid() {
        assert_eq!(generalized("2023123123595aZ"), Err(Error::InvalidTime));
    }

    #[test]
    fn february_29_in_a_common_year_is_invalid() {
        assert_eq!(generalized("20230229000000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn february_29_in_a_leap_year_reads() {
        assert!(generalized("20240229000000Z").is_ok());
    }

    #[test]
    fn february_29_in_1900_is_invalid() {
        assert_eq!(generalized("19000229000000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn february_29_in_2000_reads() {
        assert!(generalized("20000229000000Z").is_ok());
    }

    #[test]
    fn april_31_is_invalid() {
        assert_eq!(generalized("20230431000000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn month_13_is_invalid() {
        assert_eq!(generalized("20231301000000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn day_zero_is_invalid() {
        assert_eq!(generalized("20230100000000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn hour_24_is_invalid() {
        assert_eq!(generalized("20230101240000Z"), Err(Error::InvalidTime));
    }

    #[test]
    fn leap_second_is_invalid() {
        assert_eq!(generalized("20231231235960Z"), Err(Error::InvalidTime));
    }
}

mod structure {
    use super::*;

    #[test]
    fn finish_rejects_trailing_data() {
        let mut reader = Reader::new(&[0x05, 0x00, 0x05, 0x00]);
        assert_eq!(
            reader.read::<Null>().and(reader.finish()),
            Err(Error::TrailingData)
        );
    }

    #[test]
    fn sequence_reads_its_components_in_order() {
        let der = [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x07];
        let mut outer = Reader::new(&der);
        let mut sequence = outer.read_sequence().unwrap();
        let components = (sequence.read::<bool>(), sequence.read::<u64>());
        assert_eq!(components, (Ok(true), Ok(7)));
    }

    #[test]
    fn explicit_tag_wraps_the_inner_element() {
        let der = [0xa0, 0x03, 0x02, 0x01, 0x02];
        let mut explicit = Reader::new(&der).read_explicit(0).unwrap();
        assert_eq!(explicit.read::<u64>(), Ok(2));
    }

    #[test]
    fn implicit_tag_replaces_the_universal_tag() {
        let der = [0x81, 0x01, 0xff];
        assert_eq!(Reader::new(&der).read_implicit::<bool>(1), Ok(true));
    }

    #[test]
    fn implicit_tag_on_constructed_type_reads_as_constructed() {
        let der = [0xa2, 0x03, 0x05, 0x01, 0x00];
        let mut reader = Reader::new(&der);
        assert_eq!(
            reader
                .read_constructed(Tag::context_constructed(2))
                .map(|r| r.is_empty()),
            Ok(false)
        );
    }

    #[test]
    fn constructed_read_refuses_a_form_der_forbids() {
        let constructed_octet_string = Tag::new(Class::Universal, true, 4);
        assert_eq!(
            Reader::new(&[0x24, 0x00])
                .read_constructed(constructed_octet_string)
                .map(|r| r.is_empty()),
            Err(Error::InvalidTag)
        );
    }

    #[test]
    fn absent_optional_returns_none_without_reading() {
        let mut reader = Reader::new(&[0x02, 0x01, 0x05]);
        let absent = reader.read_optional::<bool>();
        assert_eq!((absent, reader.read::<u64>()), (Ok(None), Ok(5)));
    }

    #[test]
    fn present_optional_returns_the_value() {
        assert_eq!(
            Reader::new(&[0x01, 0x01, 0xff]).read_optional::<bool>(),
            Ok(Some(true))
        );
    }

    #[test]
    fn optional_at_end_returns_none() {
        assert_eq!(Reader::new(&[]).read_optional::<bool>(), Ok(None));
    }

    #[test]
    fn optional_with_invalid_contents_is_an_error() {
        assert_eq!(
            Reader::new(&[0x01, 0x01, 0x01]).read_optional::<bool>(),
            Err(Error::InvalidBoolean)
        );
    }

    #[test]
    fn absent_optional_explicit_returns_none() {
        let mut reader = Reader::new(&[0x02, 0x01, 0x05]);
        assert!(matches!(reader.read_optional_explicit(0), Ok(None)));
    }

    #[test]
    fn absent_optional_implicit_returns_none() {
        let mut reader = Reader::new(&[0x02, 0x01, 0x05]);
        assert_eq!(reader.read_optional_implicit::<bool>(0), Ok(None));
    }

    #[test]
    fn failed_read_leaves_the_reader_in_place() {
        let mut reader = Reader::new(&[0x01, 0x01, 0x01]);
        let _ = reader.read::<bool>();
        assert_eq!(reader.read_element().map(|e| e.contents()), Ok(&[0x01][..]));
    }

    #[test]
    fn peek_tag_does_not_advance() {
        let reader = Reader::new(&[0x05, 0x00]);
        assert_eq!(
            (reader.peek_tag(), reader.peek_tag()),
            (Ok(Some(Tag::NULL)), Ok(Some(Tag::NULL)))
        );
    }

    #[test]
    fn peek_tag_at_end_is_none() {
        assert_eq!(Reader::new(&[]).peek_tag(), Ok(None));
    }
}

mod nesting {
    use super::*;

    fn nested_sequences(levels: usize) -> Vec<u8> {
        fn nest(writer: &mut Writer, levels: usize) {
            if levels > 0 {
                writer.sequence(|w| nest(w, levels - 1));
            }
        }
        let mut writer = Writer::new();
        nest(&mut writer, levels);
        writer.into_vec()
    }

    fn descend(reader: &mut Reader<'_>) -> Result<usize, Error> {
        if reader.is_empty() {
            return Ok(0);
        }
        let mut inner = reader.read_sequence()?;
        Ok(descend(&mut inner)? + 1)
    }

    #[test]
    fn max_depth_levels_read() {
        let der = nested_sequences(Reader::MAX_DEPTH);
        assert_eq!(descend(&mut Reader::new(&der)), Ok(Reader::MAX_DEPTH));
    }

    #[test]
    fn one_level_past_max_depth_is_rejected() {
        let der = nested_sequences(Reader::MAX_DEPTH + 1);
        assert_eq!(descend(&mut Reader::new(&der)), Err(Error::NestingLimit));
    }
}

mod debug {
    use super::*;

    #[test]
    fn values_that_may_hold_keys_print_their_length_and_not_their_bytes() {
        let der = [
            0x30, 0x0a, 0x02, 0x02, 0x00, 0xde, 0x03, 0x02, 0x00, 0xad, 0x04, 0x00,
        ];
        let mut outer = Reader::new(&der);
        let mut sequence = outer.read_sequence().expect("SEQUENCE");
        let printed = [
            format!("{sequence:?}"),
            format!("{:?}", sequence.read::<Integer>().expect("INTEGER")),
            format!("{:?}", sequence.read::<BitString>().expect("BIT STRING")),
            format!("{:?}", OctetString::new(&[0xbe, 0xef])),
            format!("{:?}", Reader::new(&der).read_element().expect("element")),
        ];
        assert_eq!(
            printed,
            [
                "Reader { input: [10 bytes], depth: 1 }",
                "Integer { bytes: [2 bytes] }",
                "BitString { unused_bits: 0, bytes: [1 bytes] }",
                "OctetString([2 bytes])",
                "Element { tag: Tag { class: Universal, constructed: true, number: 16 }, \
                 contents: [10 bytes] }",
            ]
        );
    }
}
