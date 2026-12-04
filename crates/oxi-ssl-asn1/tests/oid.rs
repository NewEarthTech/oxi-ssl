//! OBJECT IDENTIFIER edge cases: the first-arc rules, arcs at and past
//! `u128::MAX`, and the DER subidentifier rules of X.690 8.19.

use oxi_ssl_asn1::{Error, ObjectIdentifier, Primitive, Reader};

const ML_KEM_768: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.2");
const U128_MAX_ARC: &str = "2.25.340282366920938463463374607431768211455";

fn parse(text: &str) -> Result<ObjectIdentifier, Error> {
    text.parse()
}

mod dotted {
    use super::*;

    #[test]
    fn ml_kem_768_encodes_per_x690() {
        assert_eq!(
            ML_KEM_768.as_bytes(),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]
        );
    }

    #[test]
    fn display_writes_dotted_form() {
        assert_eq!(ML_KEM_768.to_string(), "2.16.840.1.101.3.4.4.2");
    }

    #[test]
    fn root_2_takes_a_second_arc_above_39() {
        assert_eq!(
            parse("2.999.3").map(|o| o.as_bytes().to_vec()),
            Ok(vec![0x88, 0x37, 0x03])
        );
    }

    #[test]
    fn root_2_with_large_second_arc_displays() {
        assert_eq!(
            parse("2.999.3").map(|o| o.to_string()),
            Ok("2.999.3".into())
        );
    }

    #[test]
    fn root_1_takes_second_arc_39() {
        assert_eq!(parse("1.39").map(|o| o.as_bytes().to_vec()), Ok(vec![0x4f]));
    }

    #[test]
    fn root_1_rejects_second_arc_40() {
        assert_eq!(parse("1.40"), Err(Error::InvalidOid));
    }

    #[test]
    fn root_0_rejects_second_arc_40() {
        assert_eq!(parse("0.40"), Err(Error::InvalidOid));
    }

    #[test]
    fn root_3_is_invalid() {
        assert_eq!(parse("3.1"), Err(Error::InvalidOid));
    }

    #[test]
    fn zero_zero_encodes_to_one_zero_octet() {
        assert_eq!(parse("0.0").map(|o| o.as_bytes().to_vec()), Ok(vec![0x00]));
    }

    #[test]
    fn one_arc_is_invalid() {
        assert_eq!(parse("1"), Err(Error::InvalidOid));
    }

    #[test]
    fn empty_text_is_invalid() {
        assert_eq!(parse(""), Err(Error::InvalidOid));
    }

    #[test]
    fn trailing_dot_is_invalid() {
        assert_eq!(parse("1.2."), Err(Error::InvalidOid));
    }

    #[test]
    fn empty_arc_is_invalid() {
        assert_eq!(parse("1..2"), Err(Error::InvalidOid));
    }

    #[test]
    fn leading_zero_is_invalid() {
        assert_eq!(parse("1.2.03"), Err(Error::InvalidOid));
    }

    #[test]
    fn letter_is_invalid() {
        assert_eq!(parse("1.2.a"), Err(Error::InvalidOid));
    }

    #[test]
    fn arc_u128_max_round_trips_through_display() {
        assert_eq!(
            parse(U128_MAX_ARC).map(|o| o.to_string()),
            Ok(U128_MAX_ARC.into())
        );
    }

    #[test]
    fn arc_u128_max_takes_19_octets() {
        assert_eq!(parse(U128_MAX_ARC).map(|o| o.as_bytes()[1..].len()), Ok(19));
    }

    #[test]
    fn arc_above_u128_max_is_invalid() {
        assert_eq!(
            parse("2.25.340282366920938463463374607431768211456"),
            Err(Error::InvalidOid)
        );
    }

    #[test]
    fn second_arc_that_overflows_with_root_2_is_invalid() {
        assert_eq!(
            parse("2.340282366920938463463374607431768211455"),
            Err(Error::InvalidOid)
        );
    }

    #[test]
    fn text_past_max_len_is_invalid() {
        let text = format!("1.2{}", ".1".repeat(ObjectIdentifier::MAX_LEN));
        assert_eq!(parse(&text), Err(Error::InvalidOid));
    }
}

mod der {
    use super::*;

    #[test]
    fn read_identifier_equals_the_constant() {
        let der = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
        ];
        assert_eq!(Reader::new(&der).read::<ObjectIdentifier>(), Ok(ML_KEM_768));
    }

    #[test]
    fn first_subidentifier_from_80_displays_root_2() {
        assert_eq!(
            ObjectIdentifier::decode(&[0x88, 0x37, 0x03]).map(|o| o.to_string()),
            Ok("2.999.3".into())
        );
    }

    #[test]
    fn empty_contents_are_invalid() {
        assert_eq!(ObjectIdentifier::decode(&[]), Err(Error::InvalidOid));
    }

    #[test]
    fn leading_0x80_in_a_subidentifier_is_invalid() {
        assert_eq!(
            ObjectIdentifier::decode(&[0x2a, 0x80, 0x01]),
            Err(Error::InvalidOid)
        );
    }

    #[test]
    fn leading_0x80_in_the_first_subidentifier_is_invalid() {
        assert_eq!(
            ObjectIdentifier::decode(&[0x80, 0x2a]),
            Err(Error::InvalidOid)
        );
    }

    #[test]
    fn contents_ending_inside_a_subidentifier_are_invalid() {
        assert_eq!(
            ObjectIdentifier::decode(&[0x2a, 0x81]),
            Err(Error::InvalidOid)
        );
    }

    #[test]
    fn arc_of_two_to_the_128_is_invalid() {
        let mut contents = vec![0x2a, 0x84];
        contents.extend([0x80; 17]);
        contents.push(0x00);
        assert_eq!(ObjectIdentifier::decode(&contents), Err(Error::InvalidOid));
    }

    #[test]
    fn contents_of_max_len_read() {
        let contents = [0x01; ObjectIdentifier::MAX_LEN];
        assert_eq!(
            ObjectIdentifier::decode(&contents).map(|o| o.as_bytes().len()),
            Ok(ObjectIdentifier::MAX_LEN)
        );
    }

    #[test]
    fn max_len_is_127_octets() {
        assert_eq!(
            [
                ObjectIdentifier::decode(&[0x01; 127]).map(|o| o.as_bytes().len()),
                ObjectIdentifier::decode(&[0x01; 128]).map(|o| o.as_bytes().len()),
            ],
            [Ok(127), Err(Error::InvalidOid)]
        );
    }

    #[test]
    fn contents_past_max_len_are_invalid() {
        let contents = [0x01; ObjectIdentifier::MAX_LEN + 1];
        assert_eq!(ObjectIdentifier::decode(&contents), Err(Error::InvalidOid));
    }
}
