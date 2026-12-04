//! Known answers for oxi-ssl-bignum from Python's built-in integers
//! (vectors/bignum/bignum.kat, made by scripts/vectors/bignum.py).

#![forbid(unsafe_code)]

use oxi_ssl::bignum::{Modulus, Uint, prime};
use oxi_ssl::rand::{Error, Rng};
use oxi_ssl_conformance::kat::{self, Record};

/// A deterministic test generator (xorshift64*), not for keys.
struct TestRng(u64);

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for byte in dest {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *byte = (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
        }
        Ok(())
    }
}

fn records(op: &str) -> Vec<Record> {
    let all = kat::load("bignum/bignum.kat").unwrap_or_else(|err| panic!("{err}"));
    let selected: Vec<Record> = all
        .into_iter()
        .filter(|r| r.get("op") == Some(op))
        .collect();
    assert!(!selected.is_empty(), "no `{op}` records");
    selected
}

fn uint(record: &Record, key: &str) -> Uint {
    let bytes = record
        .bytes(key)
        .unwrap_or_else(|| panic!("line {}: bad `{key}`", record.line));
    Uint::from_be_bytes(&bytes)
}

fn hex_of(value: &Uint) -> String {
    let bytes = value
        .to_be_bytes(8 * value.nlimbs())
        .unwrap_or_else(|err| panic!("{err}"));
    oxi_ssl_conformance::to_hex(&bytes)
}

/// Runs `check` on every record of `op` and fails with every mismatch.
fn check_all(op: &str, mut check: impl FnMut(&Record) -> Option<String>) {
    let failures: Vec<String> = records(op)
        .iter()
        .filter_map(|r| check(r).map(|why| format!("line {}: {why}", r.line)))
        .collect();
    assert!(
        failures.is_empty(),
        "{} `{op}` failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn expect_hex(got: &Uint, record: &Record) -> Option<String> {
    let want = record.get("r").unwrap_or_default();
    let got = hex_of(got);
    (got != want).then(|| format!("got {got}, want {want}"))
}

#[test]
fn mul_matches_python() {
    check_all("mul", |r| expect_hex(&uint(r, "a").mul(&uint(r, "b")), r));
}

#[test]
fn modular_reduction_matches_python() {
    check_all("mod", |r| {
        let modulus = match Modulus::new(&uint(r, "m")) {
            Ok(modulus) => modulus,
            Err(err) => return Some(format!("Modulus::new: {err}")),
        };
        expect_hex(&modulus.reduce(&uint(r, "x")), r)
    });
}

#[test]
fn constant_time_modexp_matches_python() {
    check_all("modexp", |r| {
        let modulus = match Modulus::new(&uint(r, "m")) {
            Ok(modulus) => modulus,
            Err(err) => return Some(format!("Modulus::new: {err}")),
        };
        let base = modulus.to_residue(&uint(r, "base"));
        expect_hex(&modulus.to_uint(&modulus.pow(&base, &uint(r, "exp"))), r)
    });
}

#[test]
fn vartime_modexp_matches_python() {
    check_all("modexp", |r| {
        let modulus = match Modulus::new(&uint(r, "m")) {
            Ok(modulus) => modulus,
            Err(err) => return Some(format!("Modulus::new: {err}")),
        };
        let base = modulus.to_residue(&uint(r, "base"));
        expect_hex(
            &modulus.to_uint(&modulus.pow_vartime(&base, &uint(r, "exp"))),
            r,
        )
    });
}

#[test]
fn inv_mod_matches_python() {
    check_all("inv", |r| {
        let got: Option<Uint> = uint(r, "x").inv_mod(&uint(r, "m")).into_option();
        match (got, r.get("r")) {
            (None, Some("none")) => None,
            (Some(got), Some(want)) if want != "none" => expect_hex(&got, r),
            (got, want) => Some(format!("got {:?}, want {want:?}", got.map(|g| hex_of(&g)))),
        }
    });
}

#[test]
fn gcd_matches_python() {
    check_all("gcd", |r| expect_hex(&uint(r, "a").gcd(&uint(r, "b")), r));
}

#[test]
fn lcm_matches_python() {
    check_all("lcm", |r| expect_hex(&uint(r, "a").lcm(&uint(r, "b")), r));
}

#[test]
fn primality_matches_known_primes_and_composites() {
    let mut rng = TestRng(0x6f78_692d_7373_6c21);
    check_all("prime", |r| {
        let got = prime::is_probable_prime(&uint(r, "w"), &mut rng).map(bool::from);
        let want = r.get("expected") == Some("true");
        (got != Ok(want)).then(|| format!("{}: got {got:?}", r.get("source").unwrap_or_default()))
    });
}
