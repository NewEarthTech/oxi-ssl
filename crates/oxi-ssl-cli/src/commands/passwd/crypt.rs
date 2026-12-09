//! The password hashing schemes of `passwd`, from their published
//! descriptions: MD5-crypt as Poul-Henning Kamp wrote it for FreeBSD, with
//! Apache's `$apr1$` and AIX's unprefixed variants, and SHA-256 and SHA-512
//! crypt from Ulrich Drepper's specification
//! (<https://www.akkadia.org/drepper/SHA-crypt.txt>).
//!
//! OpenSSL's library has no such API, so the schemes live here.
//!
//! The password and every digest computed from it live in zeroizing
//! buffers. No branch, loop bound, or memory index depends on the
//! password's bytes: loops run on its length, which the schemes make
//! public in their timing anyway. SHA-crypt's step 20 repeats the salt
//! `16 + A[0]` times, where `A[0]` is the first byte of a digest of the
//! password, so the digest of every count from 16 to 271 is computed and
//! the one wanted is selected with [`subtle`]. The salt is public, so those
//! digests are too until one is chosen.

use oxi_ssl::hash::{Digest, Md5, Sha256, Sha512};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

/// A scheme, as `passwd` names it with `-1`, `-apr1`, `-aixmd5`, `-5`, or
/// `-6`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// MD5-crypt, `$1$`.
    Md5,
    /// Apache's MD5-crypt, `$apr1$`.
    Apr1,
    /// AIX's MD5-crypt: no magic string in the hash or the output.
    AixMd5,
    /// SHA-256 crypt, `$5$`.
    Sha256,
    /// SHA-512 crypt, `$6$`.
    Sha512,
}

/// The characters of the crypt base64 alphabet, in order.
pub const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// SHA-crypt's rounds when the salt names none, and the bounds a named
/// count is clamped to.
const DEFAULT_ROUNDS: u64 = 5000;
const MIN_ROUNDS: u64 = 1000;
const MAX_ROUNDS: u64 = 999_999_999;

/// The salt prefix that names SHA-crypt's rounds.
const ROUNDS_PREFIX: &[u8] = b"rounds=";

impl Scheme {
    /// How many salt bytes the scheme keeps; it drops the rest.
    pub const fn salt_len(self) -> usize {
        match self {
            Self::Md5 | Self::Apr1 | Self::AixMd5 => 8,
            Self::Sha256 | Self::Sha512 => 16,
        }
    }

    /// The text before the salt in the output.
    const fn magic(self) -> &'static [u8] {
        match self {
            Self::Md5 => b"$1$",
            Self::Apr1 => b"$apr1$",
            Self::AixMd5 => b"",
            Self::Sha256 => b"$5$",
            Self::Sha512 => b"$6$",
        }
    }
}

/// The hash of `password` under `scheme` and `salt`, as `passwd` prints
/// it: the magic string, the salt as kept, `$`, and the hash in the crypt
/// base64 alphabet. `None` where the oracle's SHA-crypt fails: for an
/// empty password, an empty salt, or a `rounds=` prefix whose count does
/// not end at a `$` or leaves no salt after it.
pub fn crypt(scheme: Scheme, password: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    match scheme {
        Scheme::Md5 | Scheme::Apr1 | Scheme::AixMd5 => {
            let salt = salt.get(..scheme.salt_len()).unwrap_or(salt);
            let digest = md5_crypt(scheme.magic(), password, salt);
            let mut out = [scheme.magic(), salt, b"$"].concat();
            encode(digest.as_ref(), &MD5_ORDER, 2, &mut out);
            Some(out)
        }
        Scheme::Sha256 | Scheme::Sha512 => {
            if password.is_empty() {
                return None;
            }
            let salt = ShaSalt::parse(salt, scheme.salt_len())?;
            let mut out = scheme.magic().to_vec();
            if let Some(rounds) = salt.named {
                out.extend_from_slice(format!("rounds={rounds}$").as_bytes());
            }
            out.extend_from_slice(salt.salt);
            out.push(b'$');
            if scheme == Scheme::Sha256 {
                let digest = sha256_crypt(password, salt.salt, salt.rounds);
                encode(digest.as_ref(), &SHA256_ORDER, 3, &mut out);
            } else {
                let digest = sha512_crypt(password, salt.salt, salt.rounds);
                encode(digest.as_ref(), &SHA512_ORDER, 2, &mut out);
            }
            Some(out)
        }
    }
}

/// A SHA-crypt salt with its rounds.
#[derive(Debug, PartialEq, Eq)]
pub struct ShaSalt<'a> {
    /// The salt bytes the hash uses, at most the scheme's length.
    pub salt: &'a [u8],
    /// The rounds the hash runs.
    pub rounds: u64,
    /// The rounds as the output names them, when the salt named any.
    pub named: Option<u64>,
}

impl<'a> ShaSalt<'a> {
    /// Reads `salt` as the oracle does: an optional `rounds=` prefix, a
    /// count read as C's `strtoul` reads it in base 10 (white space, a
    /// sign, digits; a negative count wraps, and one past 64 bits is
    /// the largest), which must end at a `$`, then at most `max` bytes of
    /// salt. The count is clamped to 1,000 to 999,999,999 rounds. `None`
    /// for no salt or a count that does not end at a `$`.
    pub fn parse(salt: &'a [u8], max: usize) -> Option<Self> {
        let (salt, rounds, named) = match salt.strip_prefix(ROUNDS_PREFIX) {
            Some(rest) => {
                let (count, end) = strtoul(rest);
                let rest = rest.get(end..)?.strip_prefix(b"$")?;
                let rounds = count.clamp(MIN_ROUNDS, MAX_ROUNDS);
                (rest, rounds, Some(rounds))
            }
            None => (salt, DEFAULT_ROUNDS, None),
        };
        let salt = salt.get(..max).unwrap_or(salt);
        if salt.is_empty() {
            return None;
        }
        Some(Self {
            salt,
            rounds,
            named,
        })
    }
}

/// C's `strtoul` in base 10: the value and how many bytes it read, 0 when
/// it read no digits. Past 64 bits the value is `u64::MAX`; after a `-`
/// it wraps around 2^64.
fn strtoul(text: &[u8]) -> (u64, usize) {
    let start = text
        .iter()
        .position(|byte| !b" \t\n\x0b\x0c\r".contains(byte))
        .unwrap_or(text.len());
    let (negative, sign) = match text.get(start) {
        Some(b'-') => (true, 1),
        Some(b'+') => (false, 1),
        _ => (false, 0),
    };
    let digits_start = start + sign;
    let digits = text
        .get(digits_start..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 {
        return (0, 0);
    }
    let value = text
        .get(digits_start..digits_start + digits)
        .unwrap_or_default()
        .iter()
        .try_fold(0u64, |value, &digit| {
            value
                .checked_mul(10)
                .and_then(|value| value.checked_add(u64::from(digit - b'0')))
        });
    let value = match value {
        None => u64::MAX,
        Some(value) if negative => value.wrapping_neg(),
        Some(value) => value,
    };
    (value, digits_start + digits)
}

/// The order MD5-crypt takes the digest's bytes in, three to a group of
/// four characters, the most significant first; the last group is byte 11
/// alone, in two characters.
const MD5_ORDER: [[usize; 3]; 6] = [
    [0, 6, 12],
    [1, 7, 13],
    [2, 8, 14],
    [3, 9, 15],
    [4, 10, 5],
    [ZERO, ZERO, 11],
];

/// The order of Drepper's specification for SHA-256 crypt; the last
/// group is three characters.
const SHA256_ORDER: [[usize; 3]; 11] = [
    [0, 10, 20],
    [21, 1, 11],
    [12, 22, 2],
    [3, 13, 23],
    [24, 4, 14],
    [15, 25, 5],
    [6, 16, 26],
    [27, 7, 17],
    [18, 28, 8],
    [9, 19, 29],
    [ZERO, 31, 30],
];

/// The order of Drepper's specification for SHA-512 crypt; the last
/// group is two characters.
const SHA512_ORDER: [[usize; 3]; 22] = [
    [0, 21, 42],
    [22, 43, 1],
    [44, 2, 23],
    [3, 24, 45],
    [25, 46, 4],
    [47, 5, 26],
    [6, 27, 48],
    [28, 49, 7],
    [50, 8, 29],
    [9, 30, 51],
    [31, 52, 10],
    [53, 11, 32],
    [12, 33, 54],
    [34, 55, 13],
    [56, 14, 35],
    [15, 36, 57],
    [37, 58, 16],
    [59, 17, 38],
    [18, 39, 60],
    [40, 61, 19],
    [62, 20, 41],
    [ZERO, ZERO, 63],
];

/// A place in an order that stands for a zero byte.
const ZERO: usize = usize::MAX;

/// Appends `digest` in the crypt base64 alphabet: each group of three bytes
/// in `order` as one 24-bit number, the first byte most significant,
/// written six bits at a time from the least significant, four characters
/// a group, `last` for the final one. The hash is printed, so it is
/// public: the alphabet is indexed by its bits.
fn encode(digest: &[u8], order: &[[usize; 3]], last: usize, out: &mut Vec<u8>) {
    for (index, group) in order.iter().enumerate() {
        let byte = |place: usize| u32::from(digest.get(place).copied().unwrap_or(0));
        let mut value = group
            .iter()
            .fold(0u32, |value, &place| value << 8 | byte(place));
        let chars = if index + 1 == order.len() { last } else { 4 };
        for _ in 0..chars {
            out.push(ALPHABET[(value & 0x3f) as usize]);
            value >>= 6;
        }
    }
}

/// MD5-crypt's digest of `password` under `salt`, with `magic` hashed in
/// as the scheme names it. Kept out of line as a root of the
/// constant-time scan (scripts/ct-scans/passwd.scan).
#[inline(never)]
fn md5_crypt(magic: &[u8], password: &[u8], salt: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut alternate = Zeroizing::new([0u8; 16]);
    let mut state = Md5::default();
    state.update(password);
    state.update(salt);
    state.update(password);
    state.finalize_into(&mut alternate);

    state.update(password);
    state.update(magic);
    state.update(salt);
    let mut left = password.len();
    while left > 0 {
        let take = left.min(16);
        state.update(alternate.get(..take).unwrap_or_default());
        left -= take;
    }
    // The bits of the length, lowest first: a zero byte for a one, the
    // password's first byte for a zero. An empty password adds nothing.
    let first = password.get(..1).unwrap_or_default();
    let mut bits = password.len();
    while bits != 0 {
        if bits & 1 == 1 {
            state.update(&[0]);
        } else {
            state.update(first);
        }
        bits >>= 1;
    }
    let mut digest = Zeroizing::new([0u8; 16]);
    state.finalize_into(&mut digest);

    for round in 0..1000 {
        if round & 1 == 1 {
            state.update(password);
        } else {
            state.update(digest.as_ref());
        }
        if round % 3 != 0 {
            state.update(salt);
        }
        if round % 7 != 0 {
            state.update(password);
        }
        if round & 1 == 1 {
            state.update(digest.as_ref());
        } else {
            state.update(password);
        }
        state.finalize_into(&mut digest);
    }
    digest
}

/// SHA-256 crypt's digest: [`sha_crypt`] in a body that is not generic, out
/// of line, so the constant-time scan can root it
/// (scripts/ct-scans/passwd.scan).
#[inline(never)]
fn sha256_crypt(
    password: &[u8],
    salt: &[u8],
    rounds: u64,
) -> Zeroizing<<Sha256 as Digest>::Output> {
    sha_crypt::<Sha256>(password, salt, rounds)
}

/// SHA-512 crypt's digest, as [`sha256_crypt`] is SHA-256's.
#[inline(never)]
fn sha512_crypt(
    password: &[u8],
    salt: &[u8],
    rounds: u64,
) -> Zeroizing<<Sha512 as Digest>::Output> {
    sha_crypt::<Sha512>(password, salt, rounds)
}

/// SHA-crypt's digest of `password` under `salt` after `rounds` rounds, by
/// the numbered steps of Drepper's specification.
fn sha_crypt<D: Digest>(password: &[u8], salt: &[u8], rounds: u64) -> Zeroizing<D::Output> {
    let output_len = D::OUTPUT_LEN;
    // Steps 4 to 8: digest B.
    let mut b = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut state = D::default();
    state.update(password);
    state.update(salt);
    state.update(password);
    state.finalize_into(&mut b);

    // Steps 1 to 3 and 9 to 12: digest A.
    state.update(password);
    state.update(salt);
    let mut left = password.len();
    while left > 0 {
        let take = left.min(output_len);
        state.update(b.as_ref().get(..take).unwrap_or_default());
        left -= take;
    }
    let mut bits = password.len();
    while bits != 0 {
        if bits & 1 == 1 {
            state.update(b.as_ref());
        } else {
            state.update(password);
        }
        bits >>= 1;
    }
    let mut a = Zeroizing::new(D::ZEROED_OUTPUT);
    state.finalize_into(&mut a);

    // Steps 13 to 16: P, the digest of the password repeated once per
    // byte of it, repeated to the password's length.
    let mut dp = Zeroizing::new(D::ZEROED_OUTPUT);
    for _ in 0..password.len() {
        state.update(password);
    }
    state.finalize_into(&mut dp);
    let p: Zeroizing<Vec<u8>> = Zeroizing::new(
        dp.as_ref()
            .iter()
            .copied()
            .cycle()
            .take(password.len())
            .collect(),
    );

    // Steps 17 to 20: S, the digest of the salt repeated 16 + A[0] times,
    // cut to the salt's length. Every count is digested; the one A[0]
    // names is selected without a branch on it.
    let wanted = 16 + u16::from(a.as_ref().first().copied().unwrap_or(0));
    let mut ds = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut candidate = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut salts = D::default();
    for count in 1..=271u16 {
        salts.update(salt);
        if count < 16 {
            continue;
        }
        let mut finished = salts.clone();
        finished.finalize_into(&mut candidate);
        let chosen = count.ct_eq(&wanted);
        for (out, &byte) in ds.as_mut().iter_mut().zip(candidate.as_ref()) {
            out.conditional_assign(&byte, chosen);
        }
    }
    let s = ds.as_ref().get(..salt.len()).unwrap_or_default();

    // Steps 21 and 22: the rounds, each over the digest before it.
    let mut digest = a;
    for round in 0..rounds {
        if round & 1 == 1 {
            state.update(&p);
        } else {
            state.update(digest.as_ref());
        }
        if round % 3 != 0 {
            state.update(s);
        }
        if round % 7 != 0 {
            state.update(&p);
        }
        if round & 1 == 1 {
            state.update(digest.as_ref());
        } else {
            state.update(&p);
        }
        state.finalize_into(&mut digest);
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::{Scheme, ShaSalt, crypt, strtoul};

    fn hash(scheme: Scheme, password: &str, salt: &str) -> String {
        let out = crypt(scheme, password.as_bytes(), salt.as_bytes()).unwrap_or_default();
        String::from_utf8(out).unwrap_or_default()
    }

    /// The test vectors at the end of Drepper's specification, SHA-256
    /// then SHA-512. The specification's fourth vector names rounds=10, and
    /// its output names the minimum, 1,000, that the count is clamped to.
    #[test]
    fn drepper_vectors() {
        let vectors = [
            (
                Scheme::Sha256,
                "saltstring",
                "Hello world!",
                "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            ),
            (
                Scheme::Sha256,
                "rounds=10000$saltstringsaltstring",
                "Hello world!",
                "$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA",
            ),
            (
                Scheme::Sha256,
                "rounds=5000$toolongsaltstring",
                "This is just a test",
                "$5$rounds=5000$toolongsaltstrin$Un/5jzAHMgOGZ5.mWJpuVolil07guHPvOW8mGRcvxa5",
            ),
            (
                Scheme::Sha256,
                "rounds=1400$anotherlongsaltstring",
                "a very much longer text to encrypt.  This one even stretches over morethan one line.",
                "$5$rounds=1400$anotherlongsalts$Rx.j8H.h8HjEDGomFU8bDkXm3XIUnzyxf12oP84Bnq1",
            ),
            (
                Scheme::Sha256,
                "rounds=77777$short",
                "we have a short salt string but not a short password",
                "$5$rounds=77777$short$JiO1O3ZpDAxGJeaDIuqCoEFysAe1mZNJRs3pw0KQRd/",
            ),
            (
                Scheme::Sha256,
                "rounds=123456$asaltof16chars..",
                "a short string",
                "$5$rounds=123456$asaltof16chars..$gP3VQ/6X7UUEW3HkBn2w1/Ptq2jxPyzV/cZKmF/wJvD",
            ),
            (
                Scheme::Sha256,
                "rounds=10$roundstoolow",
                "the minimum number is still observed",
                "$5$rounds=1000$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC",
            ),
            (
                Scheme::Sha512,
                "saltstring",
                "Hello world!",
                "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
            ),
            (
                Scheme::Sha512,
                "rounds=10000$saltstringsaltstring",
                "Hello world!",
                "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.",
            ),
            (
                Scheme::Sha512,
                "rounds=5000$toolongsaltstring",
                "This is just a test",
                "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0",
            ),
            (
                Scheme::Sha512,
                "rounds=1400$anotherlongsaltstring",
                "a very much longer text to encrypt.  This one even stretches over morethan one line.",
                "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1",
            ),
            (
                Scheme::Sha512,
                "rounds=77777$short",
                "we have a short salt string but not a short password",
                "$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0",
            ),
            (
                Scheme::Sha512,
                "rounds=123456$asaltof16chars..",
                "a short string",
                "$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1",
            ),
            (
                Scheme::Sha512,
                "rounds=10$roundstoolow",
                "the minimum number is still observed",
                "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.",
            ),
        ];
        for (scheme, salt, password, expected) in vectors {
            assert_eq!(hash(scheme, password, salt), expected, "{salt}");
        }
    }

    /// The examples of openssl-passwd(1), which the oracle reproduces.
    #[test]
    fn man_page_examples() {
        assert_eq!(
            [
                hash(Scheme::Md5, "password", "xxxxxxxx"),
                hash(Scheme::Apr1, "password", "xxxxxxxx"),
                hash(Scheme::AixMd5, "password", "xxxxxxxx"),
            ],
            [
                "$1$xxxxxxxx$UYCIxa628.9qXjpQCjM4a.",
                "$apr1$xxxxxxxx$dxHfLAsjHkDRmG83UXe8K0",
                "xxxxxxxx$8Oaipk/GPKhC64w/YVeFD/",
            ]
        );
    }

    /// Hashes the 4.1.1 oracle printed: salts kept whole up to their
    /// length, `$` included, empty salts, an empty password, and passwords
    /// past one digest's length.
    #[test]
    fn oracle_vectors() {
        let long = "a".repeat(256);
        let vectors = [
            (
                Scheme::Md5,
                "ab",
                "password",
                "$1$ab$oKsM6dtDD2L1bKowOBX.7.",
            ),
            (
                Scheme::Md5,
                "0123456789",
                "pw",
                "$1$01234567$Bsbzj8yPJSxFRM2HX7Ero0",
            ),
            (Scheme::Md5, "", "pw", "$1$$F0Fc2lbYpzr3KKdKkM0Wj."),
            (
                Scheme::Md5,
                "ab$cd",
                "pw",
                "$1$ab$cd$HjOd73vVhIPeTPzrONdey0",
            ),
            (Scheme::Md5, "ab", "", "$1$ab$rn6aQS/o7141mj179E/zA."),
            (Scheme::Md5, "ab", "a\r", "$1$ab$S0Zj5Gana81v9U7iQEN9n1"),
            (Scheme::Md5, "ab", &long, "$1$ab$LxE4/3MvRyoxmYesLUVlH."),
            (Scheme::Apr1, "", "pw", "$apr1$$w7neMnnY7ZMxFRIT9tS6m."),
            (
                Scheme::Apr1,
                "a b",
                "pw",
                "$apr1$a b$rJQ/WZGOlAfbP8QMkp/Vm/",
            ),
            (Scheme::AixMd5, "", "pw", "$PzbmfFmrZKbSgRWdXb.4h/"),
            (
                Scheme::AixMd5,
                "$1$ab",
                "pw",
                "$1$ab$STr./fAA5tWfZUQsiiG13.",
            ),
            (
                Scheme::AixMd5,
                "rounds=1000$x",
                "a",
                "rounds=1$S85q6OORq//rM.T26wWud1",
            ),
            (
                Scheme::Sha256,
                "01234567890123456789",
                "pw",
                "$5$0123456789012345$siWw.bGGXAiBL1m5tjkU9HqROxyg6q9xL7PY17sogc3",
            ),
            (
                Scheme::Sha256,
                "ab$cd",
                "pw",
                "$5$ab$cd$081fBYSloxQ2ORtQ.JbkcAF6nXnEfBmrNveUqaOkDQ0",
            ),
            (
                Scheme::Sha256,
                "rounds=$x",
                "pw",
                "$5$rounds=1000$x$ZGwGZ4tYalKWObwyVo/fk0AuoN.VOrWh7YVuk8PnO9C",
            ),
            (
                Scheme::Sha256,
                "rounds=05000$x",
                "pw",
                "$5$rounds=5000$x$/cBhd5GcW3piDgPuh0MUtkW8cGNHV1SzlwHMIYtAf73",
            ),
            (
                Scheme::Sha256,
                "Rounds=10$x",
                "pw",
                "$5$Rounds=10$x$0WB/qISkskWu/qxdL9a96EoidS.9wAHo2bBNCRVlEM6",
            ),
            (
                Scheme::Sha256,
                "rounds=1000$$x",
                "pw",
                "$5$rounds=1000$$x$jkeSn8GJACAYR4ePdMw3sJkO7QDVfPnrzXIIvn472L8",
            ),
            (
                Scheme::Sha256,
                "ab",
                &long,
                "$5$ab$QOmnPq7s87UOm3OSnb7iaX78sX/LBOjOAok2NIgLHIA",
            ),
            (
                Scheme::Sha512,
                "a:b",
                "pw",
                "$6$a:b$AgMBumX5bh.xbkzOoyYUd.fMu7XITAJ8vJkDPn1jjN4HK840eGj3yWSdHBDT4XOf.xwqhDG5qXygLNIb7NAvJ0",
            ),
            (
                Scheme::Sha512,
                "rounds=1000$x",
                "pw",
                "$6$rounds=1000$x$CMtRIowMr6iASdxjO.zihmTrV9pwN1b/5lSYJBbfQ/kiAYaSkuCT0Yi/gK7.GLQRz0MeUmUnfQSz0MsH41N/L/",
            ),
        ];
        for (scheme, salt, password, expected) in vectors {
            assert_eq!(hash(scheme, password, salt), expected, "{scheme:?} {salt}");
        }
    }

    /// SHA-crypt repeats the salt `16 + A[0]` times: passwords whose
    /// digest A starts with 255 and with 0, the two ends of the selection,
    /// with what the oracle printed for them.
    #[test]
    fn salt_repeats_at_both_ends_of_the_selection() {
        assert_eq!(
            [
                hash(Scheme::Sha256, "pw134", "abc"),
                hash(Scheme::Sha256, "pw5", "abc"),
                hash(Scheme::Sha512, "pw1015", "abc"),
                hash(Scheme::Sha512, "pw428", "abc"),
            ],
            [
                "$5$abc$FjHWCUiONa53IiGlnyFezGRkEXHzmy/DAf8p6cQHuj0",
                "$5$abc$hzrSCW5v7voPgQ.tX/hn5IklZAdaK45cfNwoEEPGhA5",
                "$6$abc$GFwsSNVL0SGmwMYeud1CvreuS0AvIy8TUlNY3z1zga1n6H0kkOxARASfZQzj0F4E7T7yJ3rBVDlDLPuzu.Csr0",
                "$6$abc$TbAviwh7om85q/pBhYlK3vSh9ZV4lN560etOxVO7P3AUJYwmc.Yg.icesDVJt2DUC/b8JTeAi89cmeViny11C0",
            ]
        );
    }

    #[test]
    fn sha_salts_and_passwords_the_oracle_refuses() {
        for salt in [
            "",
            "rounds=abc$x",
            "rounds=10",
            "rounds=10x$y",
            "rounds=0x10$x",
            "rounds=1000$",
            "rounds= $x",
            "rounds=+$x",
        ] {
            assert_eq!(
                crypt(Scheme::Sha256, b"pw", salt.as_bytes()),
                None,
                "{salt}"
            );
            assert_eq!(
                crypt(Scheme::Sha512, b"pw", salt.as_bytes()),
                None,
                "{salt}"
            );
        }
        assert_eq!(crypt(Scheme::Sha256, b"", b"abc"), None);
        assert_eq!(crypt(Scheme::Sha512, b"", b"abc"), None);
    }

    #[test]
    fn rounds_are_read_as_strtoul_reads_them_and_clamped() {
        let rounds = |salt: &str| ShaSalt::parse(salt.as_bytes(), 16).map(|salt| salt.rounds);
        assert_eq!(
            [
                rounds("x"),
                rounds("rounds=+5$x"),
                rounds("rounds= 5$x"),
                rounds("rounds=4999$x"),
                rounds("rounds=-5$x"),
                rounds("rounds=4294968296$x"),
                rounds("rounds=18446744073709551617$x"),
                rounds("rounds=999999999$x"),
            ],
            [
                Some(5000),
                Some(1000),
                Some(1000),
                Some(4999),
                Some(999_999_999),
                Some(999_999_999),
                Some(999_999_999),
                Some(999_999_999),
            ]
        );
        assert_eq!(strtoul(b"-1"), (u64::MAX, 2));
        assert_eq!(strtoul(b" \t42$"), (42, 4));
    }
}
