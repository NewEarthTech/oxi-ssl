//! Encoding, decoding, and base64 through the public API. The leniency cases
//! and the comparison with OpenSSL live in the conformance crate's
//! `pem_leniency.rs` and `pem_oracle.rs`.

use oxi_ssl_pem::{Error, Pem, base64, decode, decode_all, decode_labeled, encode};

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
    fn decode_rejects_three_symbols_without_their_padding() {
        assert_eq!(base64::decode(b"Zm9"), Err(Error::InvalidBase64));
        assert_eq!(base64::decode(b"AAA"), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_rejects_three_symbols_with_two_padding_symbols() {
        assert_eq!(base64::decode(b"AAA=="), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_stops_counting_padding_at_the_third_symbol() {
        let mut text = b"AA".to_vec();
        text.resize(2 + 258, b'=');
        assert_eq!(base64::decode(&text), Err(Error::InvalidBase64));
        assert_eq!(base64::decode(&[b'='; 300]), Err(Error::InvalidBase64));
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
            encode("DATA", &[1, 2, 3]).as_str(),
            "-----BEGIN DATA-----\nAQID\n-----END DATA-----\n"
        );
    }

    #[test]
    fn empty_contents_give_no_body_lines() {
        assert_eq!(
            encode("DATA", &[]).as_str(),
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
                decode(encode("DATA", &data).as_bytes()).map(|pem| pem.contents().to_vec())
                    != Ok(data)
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
            .map(|pem| (pem.label(), pem.contents()))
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
    fn decode_all_returns_three_blocks_in_order() {
        let text = b"-----BEGIN A-----\nAQ==\n-----END A-----\n-----BEGIN B-----\nAg==\n-----END B-----\n-----BEGIN C-----\nAw==\n-----END C-----\n";
        let blocks = decode_all(text).unwrap();
        assert_eq!(
            labels_and_contents(&blocks),
            [("A", &[1][..]), ("B", &[2][..]), ("C", &[3][..])]
        );
    }

    #[test]
    fn decode_returns_the_first_block() {
        assert_eq!(
            decode(TWO_BLOCKS).map(|pem| pem.label().to_owned()),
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
        assert_eq!(decode(text).map(|pem| pem.contents().to_vec()), Ok(vec![1]));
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

mod lines {
    use super::*;

    /// 48 bytes, so 64 base64 symbols with no padding.
    const LINE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v";

    fn contents(text: &str) -> Result<Vec<u8>, Error> {
        decode(text.as_bytes()).map(|pem| pem.contents().to_vec())
    }

    fn bytes(count: usize) -> Vec<u8> {
        (0..count).map(|i| (i % 48) as u8).collect()
    }

    #[test]
    fn end_label_longer_than_the_begin_label_is_a_mismatch() {
        let text = format!("-----BEGIN PRIVATE KEY-----\n{LINE}\n-----END PRIVATE KEYS-----\n");
        assert_eq!(contents(&text), Err(Error::LabelMismatch));
    }

    #[test]
    fn end_label_shorter_than_the_begin_label_is_a_mismatch() {
        let text = format!("-----BEGIN PRIVATE KEY-----\n{LINE}\n-----END PRIVATE-----\n");
        assert_eq!(contents(&text), Err(Error::LabelMismatch));
    }

    #[test]
    fn only_five_hyphens_end_the_body() {
        let text = "-----BEGIN X-----\n----\nAQID\n-----END X-----\n";
        assert_eq!(contents(text), Err(Error::InvalidBase64));
    }

    #[test]
    fn crlf_blank_line_inside_the_body_is_refused() {
        let text = "-----BEGIN X-----\r\nAQID\r\n\r\nBAUG\r\n-----END X-----\r\n";
        assert_eq!(contents(text), Err(Error::InvalidBase64));
    }

    #[test]
    fn after_a_blank_line_full_lines_and_a_short_last_line_are_read() {
        let text = format!("-----BEGIN X-----\n\n{LINE}\n{LINE}\nAQID\n-----END X-----\n");
        let mut expected = bytes(96);
        expected.extend([1, 2, 3]);
        assert_eq!(contents(&text), Ok(expected));
    }

    #[test]
    fn after_a_blank_line_a_full_last_line_is_read() {
        let text = format!("-----BEGIN X-----\n\n{LINE}\n-----END X-----\n");
        assert_eq!(contents(&text), Ok(bytes(48)));
    }

    #[test]
    fn after_a_whitespace_only_line_trailing_whitespace_does_not_count() {
        let text = format!("-----BEGIN X-----\r\n \t\r\n{LINE} \t\r\nAQID\r\n-----END X-----\r\n");
        let mut expected = bytes(48);
        expected.extend([1, 2, 3]);
        assert_eq!(contents(&text), Ok(expected));
    }

    #[test]
    fn after_a_blank_line_a_short_line_must_be_the_last() {
        let text = "-----BEGIN X-----\n\nAQID\nBAUG\n-----END X-----\n";
        assert_eq!(contents(text), Err(Error::InvalidBase64));
    }

    #[test]
    fn after_a_blank_line_a_line_longer_than_64_is_refused() {
        let text = format!("-----BEGIN X-----\n\n{LINE}AQID\n-----END X-----\n");
        assert_eq!(contents(&text), Err(Error::InvalidBase64));
        let text = format!("-----BEGIN X-----\n\n{LINE}\n{LINE}AQID\n-----END X-----\n");
        assert_eq!(contents(&text), Err(Error::InvalidBase64));
    }

    #[test]
    fn after_a_blank_line_a_body_needs_a_base64_line() {
        assert_eq!(
            contents("-----BEGIN X-----\n\n-----END X-----\n"),
            Err(Error::InvalidBase64)
        );
    }

    #[test]
    fn without_a_blank_line_lines_have_any_length() {
        let text = format!("-----BEGIN X-----\nAQID\n{LINE}AQID\n-----END X-----\n");
        let mut expected = vec![1, 2, 3];
        expected.extend(bytes(48));
        expected.extend([1, 2, 3]);
        assert_eq!(contents(&text), Ok(expected));
    }

    #[test]
    fn an_empty_body_decodes_to_no_bytes() {
        assert_eq!(
            contents("-----BEGIN X-----\n-----END X-----\n"),
            Ok(Vec::new())
        );
    }
}

mod labeled {
    use super::*;

    const KEY: &str = "-----BEGIN KEY-----\nAQID\n-----END KEY-----\n";

    fn read(text: &str) -> Result<(String, Vec<u8>), Error> {
        decode_labeled(text.as_bytes(), "KEY")
            .map(|pem| (pem.label().to_owned(), pem.contents().to_vec()))
    }

    fn key() -> Result<(String, Vec<u8>), Error> {
        Ok(("KEY".to_owned(), vec![1, 2, 3]))
    }

    #[test]
    fn the_only_block_is_read() {
        assert_eq!(read(KEY), key());
    }

    #[test]
    fn blocks_with_other_labels_are_skipped_undecoded() {
        let text = format!("-----BEGIN CERTIFICATE-----\nA*==\n-----END CERTIFICATE-----\n{KEY}");
        assert_eq!(read(&text), key());
    }

    #[test]
    fn an_encrypted_block_before_the_key_is_skipped() {
        let text = format!(
            "-----BEGIN KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAQID\n-----END KEY-----\n{KEY}"
        );
        assert_eq!(read(&text), key());
    }

    #[test]
    fn a_broken_block_with_the_label_is_skipped() {
        let text = format!("-----BEGIN KEY-----\nA*==\n-----END KEY-----\n{KEY}");
        assert_eq!(read(&text), key());
    }

    #[test]
    fn an_unterminated_block_ends_at_the_next_begin_line() {
        let text = format!("-----BEGIN CERTIFICATE-----\nBAUG\n{KEY}");
        assert_eq!(read(&text), key());
        let text = format!("-----BEGIN KEY-----\nBAUG\n{KEY}");
        assert_eq!(read(&text), key());
    }

    #[test]
    fn a_block_closed_by_another_label_is_skipped() {
        let text = format!("-----BEGIN KEY-----\nBAUG\n-----END CERTIFICATE-----\n{KEY}");
        assert_eq!(read(&text), key());
    }

    #[test]
    fn the_first_block_that_decodes_wins() {
        let text = format!("{KEY}-----BEGIN KEY-----\nBAUG\n-----END KEY-----\n");
        assert_eq!(read(&text), key());
    }

    #[test]
    fn without_the_label_there_is_no_block() {
        let text = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        assert_eq!(read(text), Err(Error::NoBlock));
        assert_eq!(read("no blocks here\n"), Err(Error::NoBlock));
    }

    #[test]
    fn when_no_block_with_the_label_decodes_the_first_error_is_returned() {
        let text = "-----BEGIN KEY-----\nA*==\n-----END KEY-----\n-----BEGIN KEY-----\nAQID\n";
        assert_eq!(read(text), Err(Error::InvalidBase64));
    }

    #[test]
    fn decode_and_decode_all_fail_where_a_broken_block_comes_first() {
        let text = format!("-----BEGIN CERTIFICATE-----\nBAUG\n{KEY}");
        assert_eq!(decode(text.as_bytes()).err(), Some(Error::MissingEnd));
        assert_eq!(decode_all(text.as_bytes()).err(), Some(Error::MissingEnd));
    }
}
