//! What the writer emits, checked byte for byte against encodings worked out
//! by hand from X.690.

use oxi_ssl_asn1::{
    BitString, DateTime, GeneralizedTime, Ia5String, Integer, Null, OctetString, PrintableString,
    Reader, Tag, UtcTime, Utf8String, Writer,
};

fn written(f: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut writer = Writer::new();
    f(&mut writer);
    writer.into_vec()
}

mod length {
    use super::*;

    #[test]
    fn length_127_uses_the_short_form() {
        let der = written(|w| w.element(Tag::OCTET_STRING, &[0; 127]));
        assert_eq!(der[..2], [0x04, 0x7f]);
    }

    #[test]
    fn length_128_uses_one_length_octet() {
        let der = written(|w| w.element(Tag::OCTET_STRING, &[0; 128]));
        assert_eq!(der[..3], [0x04, 0x81, 0x80]);
    }

    #[test]
    fn length_256_uses_two_length_octets() {
        let der = written(|w| w.element(Tag::OCTET_STRING, &[0; 256]));
        assert_eq!(der[..4], [0x04, 0x82, 0x01, 0x00]);
    }

    #[test]
    fn nested_lengths_cover_their_contents() {
        let der =
            written(|w| w.sequence(|w| w.sequence(|w| w.element(Tag::OCTET_STRING, &[0; 200]))));
        assert_eq!(der[..8], [0x30, 0x81, 0xce, 0x30, 0x81, 0xcb, 0x04, 0x81]);
    }
}

mod integer {
    use super::*;

    #[test]
    fn integer_drops_redundant_zero_octets() {
        assert_eq!(
            written(|w| w.integer(&[0x00, 0x00, 0x7f])),
            [0x02, 0x01, 0x7f]
        );
    }

    #[test]
    fn integer_keeps_the_zero_before_a_high_bit() {
        assert_eq!(
            written(|w| w.integer(&[0x00, 0x00, 0x80])),
            [0x02, 0x02, 0x00, 0x80]
        );
    }

    #[test]
    fn integer_drops_redundant_ff_octets() {
        assert_eq!(
            written(|w| w.integer(&[0xff, 0xff, 0x80])),
            [0x02, 0x01, 0x80]
        );
    }

    #[test]
    fn integer_of_no_bytes_is_zero() {
        assert_eq!(written(|w| w.integer(&[])), [0x02, 0x01, 0x00]);
    }

    #[test]
    fn unsigned_integer_adds_a_zero_before_a_high_bit() {
        assert_eq!(
            written(|w| w.unsigned_integer(&[0x80])),
            [0x02, 0x02, 0x00, 0x80]
        );
    }

    #[test]
    fn unsigned_integer_drops_leading_zeros() {
        assert_eq!(
            written(|w| w.unsigned_integer(&[0, 0, 1])),
            [0x02, 0x01, 0x01]
        );
    }

    #[test]
    fn unsigned_integer_of_zeros_is_zero() {
        assert_eq!(written(|w| w.unsigned_integer(&[0, 0])), [0x02, 0x01, 0x00]);
    }

    #[test]
    fn u64_zero_is_one_octet() {
        assert_eq!(written(|w| w.write(&0u64)), [0x02, 0x01, 0x00]);
    }

    #[test]
    fn u64_128_gets_a_leading_zero() {
        assert_eq!(written(|w| w.write(&128u64)), [0x02, 0x02, 0x00, 0x80]);
    }

    #[test]
    fn u64_max_is_nine_octets() {
        assert_eq!(
            written(|w| w.write(&u64::MAX)),
            [
                0x02, 0x09, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
            ]
        );
    }

    #[test]
    fn integer_value_writes_its_bytes() {
        let value = Integer::new(&[0xff, 0x7f]).unwrap();
        assert_eq!(written(|w| w.write(&value)), [0x02, 0x02, 0xff, 0x7f]);
    }
}

mod tags {
    use super::*;

    #[test]
    fn implicit_tag_above_30_uses_the_high_tag_number_form() {
        assert_eq!(
            written(|w| w.write_implicit(200, &Null)),
            [0x9f, 0x81, 0x48, 0x00]
        );
    }

    #[test]
    fn tag_30_is_the_last_in_the_low_tag_number_form() {
        assert_eq!(
            [
                written(|w| w.write_implicit(30, &Null)),
                written(|w| w.write_implicit(31, &Null)),
            ],
            [vec![0x9e, 0x00], vec![0x9f, 0x1f, 0x00]]
        );
    }

    #[test]
    fn implicit_tag_keeps_the_primitive_form() {
        assert_eq!(written(|w| w.write_implicit(1, &true)), [0x81, 0x01, 0xff]);
    }

    #[test]
    fn explicit_tag_wraps_the_element() {
        assert_eq!(
            written(|w| w.explicit(0, |w| w.write(&true))),
            [0xa0, 0x03, 0x01, 0x01, 0xff]
        );
    }

    #[test]
    fn u32_max_tag_number_round_trips() {
        let der = written(|w| w.element(Tag::context(u32::MAX), &[]));
        assert_eq!(
            Reader::new(&der).read_element().map(|e| e.tag()),
            Ok(Tag::context(u32::MAX))
        );
    }
}

mod set_of {
    use super::*;

    #[test]
    fn components_are_sorted_by_encoding() {
        let der = written(|w| {
            w.set_of(|w| {
                w.write(&2u64);
                w.write(&1u64);
            })
        });
        assert_eq!(der, [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]);
    }

    #[test]
    fn longer_encoding_with_lower_octets_sorts_first() {
        let der = written(|w| {
            w.set_of(|w| {
                w.write(&Null);
                w.element(Tag::OCTET_STRING, &[0x01, 0x00]);
            })
        });
        assert_eq!(der, [0x31, 0x06, 0x04, 0x02, 0x01, 0x00, 0x05, 0x00]);
    }
}

mod values {
    use super::*;

    #[test]
    fn closure_result_passes_through() {
        let mut writer = Writer::new();
        assert_eq!(writer.sequence(|_| 7), 7);
    }

    #[test]
    fn booleans_are_ff_and_zero() {
        assert_eq!(
            written(|w| {
                w.write(&true);
                w.write(&false);
            }),
            [0x01, 0x01, 0xff, 0x01, 0x01, 0x00]
        );
    }

    #[test]
    fn bit_string_writes_its_unused_bit_count_first() {
        let bits = BitString::new(1, &[0xfe]).unwrap();
        assert_eq!(written(|w| w.write(&bits)), [0x03, 0x02, 0x01, 0xfe]);
    }

    #[test]
    fn octet_string_writes_its_bytes() {
        assert_eq!(
            written(|w| w.write(&OctetString::new(&[1, 2]))),
            [0x04, 0x02, 0x01, 0x02]
        );
    }

    #[test]
    fn strings_write_their_text() {
        let der = written(|w| {
            w.write(&Utf8String::new("a"));
            w.write(&PrintableString::new("b").unwrap());
            w.write(&Ia5String::new("c").unwrap());
        });
        assert_eq!(der, [0x0c, 0x01, b'a', 0x13, 0x01, b'b', 0x16, 0x01, b'c']);
    }

    #[test]
    fn utc_time_writes_a_two_digit_year() {
        let time = UtcTime::new(DateTime::new(2009, 1, 2, 3, 4, 5).unwrap()).unwrap();
        assert_eq!(written(|w| w.write(&time))[2..], *b"090102030405Z");
    }

    #[test]
    fn generalized_time_writes_a_four_digit_year() {
        let time = GeneralizedTime::new(DateTime::new(2050, 12, 31, 23, 59, 59).unwrap());
        assert_eq!(written(|w| w.write(&time))[2..], *b"20501231235959Z");
    }
}
