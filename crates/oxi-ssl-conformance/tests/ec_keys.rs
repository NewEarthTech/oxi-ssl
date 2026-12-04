//! Key tests for P-256, P-384, and P-521: the ACVP ECDSA KeyGen and KeyVer
//! vectors (FIPS 186-5), private-key range checks, SEC 1 round trips, and key
//! generation by rejection sampling (FIPS 186-5, appendix A.2.2).

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use oxi_ssl::pkey::ec::{Curve, Error, PrivateKey, PublicKey};
use oxi_ssl::rand::{self, Rng};
use oxi_ssl_conformance::hex;
use oxi_ssl_conformance::kat::{self, Record};

fn curve(record: &Record) -> Curve {
    let name = record.get("curve").expect("curve field");
    Curve::from_name(name).unwrap_or_else(|| panic!("unknown curve {name}"))
}

/// The hex value of `key` as an integer at exactly `len` bytes, or longer
/// when the value does not fit.
fn fixed(record: &Record, key: &str, len: usize) -> Vec<u8> {
    let bytes = record
        .bytes(key)
        .unwrap_or_else(|| panic!("hex field {key}"));
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let value = &bytes[start..];
    let mut out = vec![0; len.saturating_sub(value.len())];
    out.extend_from_slice(value);
    out
}

/// The group order `n` of each curve (SP 800-186, section 3.2.1).
fn order(curve: Curve) -> Vec<u8> {
    let text = match curve {
        Curve::P256 => "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        Curve::P384 => {
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"
        }
        Curve::P521 => {
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
        }
        _ => unreachable!("only the three NIST curves exist"),
    };
    hex(text).expect("order hex")
}

/// The field prime `p` of each curve (SP 800-186, section 3.2.1), at the
/// field length.
fn prime(curve: Curve) -> Vec<u8> {
    let text = match curve {
        Curve::P256 => "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        Curve::P384 => {
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
        }
        Curve::P521 => {
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        }
        _ => unreachable!("only the three NIST curves exist"),
    };
    hex(text).expect("prime hex")
}

/// `value - small` for a big-endian `value >= small`.
fn minus(value: &[u8], small: u8) -> Vec<u8> {
    let mut out = value.to_vec();
    let mut borrow = u16::from(small);
    for byte in out.iter_mut().rev() {
        let difference = i32::from(*byte) - i32::from(borrow);
        *byte = difference.rem_euclid(256) as u8;
        borrow = u16::from(difference < 0);
    }
    out
}

const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

#[test]
fn acvp_keygen_derives_every_public_key() {
    let records = kat::load("acvp/ecdsa-keygen.kat").expect("vector file");
    assert_eq!(records.len(), 18, "six records for each curve");
    for record in &records {
        let curve = curve(record);
        let context = format!("{curve:?} tcId {}", record.get("tcId").unwrap_or("?"));
        let key =
            PrivateKey::from_bytes(curve, &fixed(record, "d", curve.order_len())).expect(&context);
        let expected = [
            vec![0x04],
            fixed(record, "qx", curve.field_len()),
            fixed(record, "qy", curve.field_len()),
        ]
        .concat();
        assert_eq!(key.public_key().to_sec1(false), expected, "{context}");
    }
}

#[test]
fn acvp_keyver_accepts_exactly_the_valid_points() {
    let records = kat::load("acvp/ecdsa-keyver.kat").expect("vector file");
    assert_eq!(records.len(), 9, "three records for each curve");
    let mut rejected = 0;
    for record in &records {
        let curve = curve(record);
        let context = format!(
            "{curve:?} tcId {} ({})",
            record.get("tcId").unwrap_or("?"),
            record.get("reason").unwrap_or("")
        );
        let encoded = [
            vec![0x04],
            fixed(record, "qx", curve.field_len()),
            fixed(record, "qy", curve.field_len()),
        ]
        .concat();
        let accepted = PublicKey::from_sec1(curve, &encoded).is_ok();
        let expected = record.get("testPassed") == Some("true");
        assert_eq!(accepted, expected, "{context}");
        rejected += usize::from(!accepted);
    }
    assert_eq!(rejected, 6);
}

#[test]
fn private_key_one_below_the_order_is_accepted() {
    for curve in CURVES {
        let bytes = minus(&order(curve), 1);
        assert!(PrivateKey::from_bytes(curve, &bytes).is_ok(), "{curve:?}");
    }
}

#[test]
fn private_key_equal_to_the_order_is_rejected() {
    for curve in CURVES {
        let result = PrivateKey::from_bytes(curve, &order(curve));
        assert_eq!(result.unwrap_err(), Error::InvalidPrivateKey, "{curve:?}");
    }
}

#[test]
fn private_key_zero_is_rejected() {
    for curve in CURVES {
        let result = PrivateKey::from_bytes(curve, &vec![0; curve.order_len()]);
        assert_eq!(result.unwrap_err(), Error::InvalidPrivateKey, "{curve:?}");
    }
}

#[test]
fn private_key_of_the_wrong_length_is_rejected() {
    let result = PrivateKey::from_bytes(Curve::P256, &[0x01; 31]);
    assert_eq!(result.unwrap_err(), Error::InvalidPrivateKey);
}

#[test]
fn order_minus_one_has_the_negated_generator_as_public_key() {
    for curve in CURVES {
        let mut one_bytes = vec![0; curve.order_len()];
        one_bytes[curve.order_len() - 1] = 1;
        let generator = PrivateKey::from_bytes(curve, &one_bytes).expect("d = 1");
        let negated = PrivateKey::from_bytes(curve, &minus(&order(curve), 1)).expect("d = n - 1");
        let g = generator.public_key().to_sec1(false);
        let minus_g = negated.public_key().to_sec1(false);
        let len = curve.field_len();
        assert_eq!(g[..=len], minus_g[..=len], "{curve:?}: same x");
        assert_ne!(g[len + 1..], minus_g[len + 1..], "{curve:?}: opposite y");
    }
}

#[test]
fn to_bytes_round_trips_the_scalar() {
    let bytes = minus(&order(Curve::P521), 2);
    let key = PrivateKey::from_bytes(Curve::P521, &bytes).expect("key");
    assert_eq!(key.to_bytes().as_bytes(), bytes);
}

#[test]
fn compressed_public_key_round_trips() {
    for curve in CURVES {
        let mut d = vec![0x5a; curve.order_len()];
        d[0] = 0x01;
        let key = PrivateKey::from_bytes(curve, &d).expect("key");
        let compressed = key.public_key().to_sec1(true);
        assert_eq!(compressed.len(), 1 + curve.field_len());
        let decoded = PublicKey::from_sec1(curve, &compressed).expect("decodes");
        assert_eq!(&decoded, key.public_key(), "{curve:?}");
    }
}

/// x = 0 is on all three curves (`b` is a square modulo each prime), so a
/// decoder that reduced x modulo p would accept `02 || p` as that point.
#[test]
fn compressed_x_at_the_prime_is_rejected_and_x_zero_is_accepted() {
    for curve in CURVES {
        for tag in [0x02, 0x03] {
            let at_prime = [vec![tag], prime(curve)].concat();
            assert_eq!(
                PublicKey::from_sec1(curve, &at_prime).unwrap_err(),
                Error::InvalidPublicKey,
                "{curve:?} tag {tag:02x}: x = p"
            );
            let zero = [vec![tag], vec![0; curve.field_len()]].concat();
            let key = PublicKey::from_sec1(curve, &zero).expect("x = 0 is on the curve");
            assert_eq!(key.to_sec1(true), zero, "{curve:?} tag {tag:02x}: x = 0");
        }
    }
}

/// The compressed tag carries the parity of y: G's y is odd on P-256 and
/// P-384 and even on P-521 (SP 800-186, section 3.2.1).
#[test]
fn compressed_generators_carry_the_parity_of_y() {
    let mut tags = Vec::new();
    for curve in CURVES {
        let mut one = vec![0; curve.order_len()];
        one[curve.order_len() - 1] = 1;
        let generator = PrivateKey::from_bytes(curve, &one).expect("d = 1");
        tags.push(generator.public_key().to_sec1(true)[0]);
    }
    assert_eq!(tags, [0x03, 0x03, 0x02]);
}

#[test]
fn public_key_from_another_curve_is_rejected() {
    let key = PrivateKey::from_bytes(Curve::P384, &[0x33; 48]).expect("key");
    let encoded = key.public_key().to_sec1(false);
    assert_eq!(
        PublicKey::from_sec1(Curve::P256, &encoded).unwrap_err(),
        Error::InvalidPublicKey
    );
}

#[test]
fn point_at_infinity_is_rejected() {
    assert_eq!(
        PublicKey::from_sec1(Curve::P256, &[0x00]).unwrap_err(),
        Error::InvalidPublicKey
    );
}

/// A generator that returns queued byte strings in order.
struct Script(VecDeque<Vec<u8>>);

impl Rng for Script {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        let next = self.0.pop_front().ok_or(rand::Error::EntropyUnavailable)?;
        assert_eq!(next.len(), dest.len(), "script entry length");
        dest.copy_from_slice(&next);
        Ok(())
    }
}

#[test]
fn generate_adds_one_to_the_candidate() {
    let mut c = vec![0; 32];
    c[31] = 5;
    let mut rng = Script(VecDeque::from([c]));
    let key = PrivateKey::generate(Curve::P256, &mut rng).expect("key");
    let mut d = vec![0; 32];
    d[31] = 6;
    assert_eq!(key.to_bytes().as_bytes(), d);
}

#[test]
fn generate_accepts_the_largest_candidate() {
    let n = order(Curve::P384);
    let mut rng = Script(VecDeque::from([minus(&n, 2)]));
    let key = PrivateKey::generate(Curve::P384, &mut rng).expect("key");
    assert_eq!(key.to_bytes().as_bytes(), minus(&n, 1));
}

#[test]
fn generate_rejects_a_candidate_of_n_minus_one_and_draws_again() {
    let n = order(Curve::P256);
    let mut second = vec![0; 32];
    second[31] = 1;
    let mut rng = Script(VecDeque::from([minus(&n, 1), second]));
    let key = PrivateKey::generate(Curve::P256, &mut rng).expect("key");
    let mut d = vec![0; 32];
    d[31] = 2;
    assert_eq!(key.to_bytes().as_bytes(), d);
}

#[test]
fn generate_keeps_only_the_order_bit_length_on_p521() {
    let mut drawn = vec![0; 66];
    drawn[0] = 0xfe;
    drawn[65] = 9;
    let mut rng = Script(VecDeque::from([drawn]));
    let key = PrivateKey::generate(Curve::P521, &mut rng).expect("key");
    let mut d = vec![0; 66];
    d[65] = 10;
    assert_eq!(key.to_bytes().as_bytes(), d);
}

#[test]
fn generate_reports_a_failing_generator() {
    let mut rng = Script(VecDeque::new());
    let result = PrivateKey::generate(Curve::P256, &mut rng);
    assert_eq!(
        result.unwrap_err(),
        Error::Rng(rand::Error::EntropyUnavailable)
    );
}

#[test]
fn generate_gives_up_on_a_generator_stuck_out_of_range() {
    let mut rng = Script(std::iter::repeat_n(vec![0xff; 32], 1000).collect());
    let result = PrivateKey::generate(Curve::P256, &mut rng);
    assert_eq!(result.unwrap_err(), Error::RandomnessRejected);
}
