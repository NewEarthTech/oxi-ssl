//! Encoding, decoding, and base64 through the public API. The leniency cases
//! and the comparison with OpenSSL live in the conformance crate's
//! `pem_leniency.rs` and `pem_oracle.rs`.

use oxi_ssl_pem::{Error, Pem, base64, decode, decode_all, encode};

const RFC_4648_VECTORS: [(&str, &str); 7] = [
    ("", ""),
    ("f", "Zg=="),
    ("fo", "Zm8="),
    ("foo", "Zm9v"),
    ("foob", "Zm9vYg=="),
    ("fooba", "Zm9vYmE="),
    ("foobar", "Zm9vYmFy"),
];

mod base64_vectors {
    use super::*;

    #[test]
    fn encode_matches_rfc_4648_section_10() {
        let encoded: Vec<String> = RFC_4648_VECTORS
            .iter()
            .map(|(data, _)| base64::encode(data.as_bytes()))
            .collect();
        let expected: Vec<&str> = RFC_4648_VECTORS.iter().map(|(_, text)| *text).collect();
        assert_eq!(encoded, expected);
    }

    #[test]
    fn decode_matches_rfc_4648_section_10() {
        let decoded: Vec<Result<Vec<u8>, Error>> = RFC_4648_VECTORS
            .iter()
            .map(|(_, text)| base64::decode(text.as_bytes()))
            .collect();
        let expected: Vec<Result<Vec<u8>, Error>> = RFC_4648_VECTORS
            .iter()
            .map(|(data, _)| Ok(data.as_bytes().to_vec()))
            .collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn decode_skips_whitespace_anywhere() {
        assert_eq!(base64::decode(b" Zm9v\r\n\tYmFy "), Ok(b"foobar".to_vec()));
    }

    #[test]
    fn decode_rejects_a_symbol_outside_the_alphabet() {
        assert_eq!(base64::decode(b"Zm9*"), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_rejects_missing_padding() {
        assert_eq!(base64::decode(b"Zg"), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_rejects_a_symbol_after_padding() {
        assert_eq!(base64::decode(b"Zg==Zg=="), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_rejects_a_lone_symbol() {
        assert_eq!(base64::decode(b"Zm9vY"), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_rejects_three_padding_symbols() {
        assert_eq!(base64::decode(b"Z==="), Err(Error::InvalidBase64));
    }

    #[test]
    fn every_byte_value_round_trips() {
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(base64::decode(base64::encode(&data).as_bytes()), Ok(data));
    }
}

mod encoding {
    use super::*;

    #[test]
    fn short_block_is_one_line() {
        assert_eq!(
            encode("DATA", &[1, 2, 3]),
            "-----BEGIN DATA-----\nAQID\n-----END DATA-----\n"
        );
    }

    #[test]
    fn empty_contents_give_no_body_lines() {
        assert_eq!(
            encode("DATA", &[]),
            "-----BEGIN DATA-----\n-----END DATA-----\n"
        );
    }

    #[test]
    fn lines_hold_64_symbols() {
        let text = encode("DATA", &[0xff; 49]);
        let lengths: Vec<usize> = text.lines().map(str::len).collect();
        assert_eq!(lengths, [20, 64, 4, 18]);
    }

    #[test]
    fn every_length_round_trips() {
        let failures: Vec<usize> = (0..300)
            .filter(|&len| {
                let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                decode(encode("DATA", &data).as_bytes()).map(|pem| pem.contents.clone()) != Ok(data)
            })
            .collect();
        assert_eq!(failures, Vec::<usize>::new());
    }
}

mod blocks {
    use super::*;

    const TWO_BLOCKS: &[u8] =
        b"first\n-----BEGIN A-----\nAQ==\n-----END A-----\nbetween\n-----BEGIN B-----\nAg==\n-----END B-----\nafter\n";

    fn labels_and_contents(blocks: &[Pem]) -> Vec<(&str, &[u8])> {
        blocks
            .iter()
            .map(|pem| (pem.label.as_str(), pem.contents.as_slice()))
            .collect()
    }

    #[test]
    fn decode_all_returns_every_block_in_order() {
        let blocks = decode_all(TWO_BLOCKS).unwrap();
        assert_eq!(
            labels_and_contents(&blocks),
            [("A", &[1][..]), ("B", &[2][..])]
        );
    }

    #[test]
    fn decode_returns_the_first_block() {
        assert_eq!(
            decode(TWO_BLOCKS).map(|pem| pem.label.clone()),
            Ok("A".into())
        );
    }

    #[test]
    fn decode_all_of_text_without_blocks_is_empty() {
        assert_eq!(
            decode_all(b"no blocks here\n").map(|blocks| blocks.len()),
            Ok(0)
        );
    }

    #[test]
    fn decode_of_text_without_blocks_is_no_block() {
        assert_eq!(decode(b"no blocks here\n").err(), Some(Error::NoBlock));
    }

    #[test]
    fn decode_all_fails_on_a_broken_later_block() {
        let text =
            b"-----BEGIN A-----\nAQ==\n-----END A-----\n-----BEGIN B-----\nA*==\n-----END B-----\n";
        assert_eq!(decode_all(text).err(), Some(Error::InvalidBase64));
    }

    #[test]
    fn decode_ignores_a_broken_later_block() {
        let text =
            b"-----BEGIN A-----\nAQ==\n-----END A-----\n-----BEGIN B-----\nA*==\n-----END B-----\n";
        assert_eq!(decode(text).map(|pem| pem.contents.clone()), Ok(vec![1]));
    }

    #[test]
    fn debug_prints_the_length_and_not_the_contents() {
        let pem = decode(b"-----BEGIN KEY-----\nAQID\n-----END KEY-----\n").unwrap();
        assert_eq!(
            format!("{pem:?}"),
            r#"Pem { label: "KEY", contents: [3 bytes] }"#
        );
    }
}
