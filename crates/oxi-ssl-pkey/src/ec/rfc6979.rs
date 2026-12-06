//! Deterministic ECDSA nonces (RFC 6979, section 3.2; FIPS 186-5, section
//! 6.3.2), generated with HMAC over the hash that made the digest.

use alloc::boxed::Box;

use oxi_ssl_hash::{
    Algorithm, Blake2b512, Blake2s256, Digest, Hmac, Keccak224, Keccak256, Keccak384, Keccak512,
    Md5, Md5Sha1, Ripemd160, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256,
    Sha256_192, Sha384, Sha512, Sha512_224, Sha512_256,
};
use zeroize::{Zeroize, Zeroizing};

use super::Error;
use super::curves::{Params, Scalar};
use super::ecdsa::{Signature, bits2int, digest_scalar, sign_with};
use super::keys::MAX_LEN;
use super::secret::SecretScalar;

/// Signs `digest`, made by `hash`, with the nonce RFC 6979 derives from the
/// private key `d` and the digest.
pub(super) fn sign<C: Params<N>, const N: usize>(
    d: &SecretScalar<C, N>,
    digest: &[u8],
    hash: Algorithm,
) -> Result<Signature, Error> {
    if digest.len() != hash.output_len() {
        return Err(Error::InvalidDigest);
    }
    match hash {
        Algorithm::Sha1 => Ok(sign_with_hash::<C, N, Sha1>(d, digest)),
        Algorithm::Sha224 => Ok(sign_with_hash::<C, N, Sha224>(d, digest)),
        Algorithm::Sha256 => Ok(sign_with_hash::<C, N, Sha256>(d, digest)),
        Algorithm::Sha384 => Ok(sign_with_hash::<C, N, Sha384>(d, digest)),
        Algorithm::Sha512 => Ok(sign_with_hash::<C, N, Sha512>(d, digest)),
        Algorithm::Sha512_224 => Ok(sign_with_hash::<C, N, Sha512_224>(d, digest)),
        Algorithm::Sha512_256 => Ok(sign_with_hash::<C, N, Sha512_256>(d, digest)),
        Algorithm::Sha3_224 => Ok(sign_with_hash::<C, N, Sha3_224>(d, digest)),
        Algorithm::Sha3_256 => Ok(sign_with_hash::<C, N, Sha3_256>(d, digest)),
        Algorithm::Sha3_384 => Ok(sign_with_hash::<C, N, Sha3_384>(d, digest)),
        Algorithm::Sha3_512 => Ok(sign_with_hash::<C, N, Sha3_512>(d, digest)),
        Algorithm::Md5 => Ok(sign_with_hash::<C, N, Md5>(d, digest)),
        Algorithm::Md5Sha1 => Ok(sign_with_hash::<C, N, Md5Sha1>(d, digest)),
        Algorithm::Ripemd160 => Ok(sign_with_hash::<C, N, Ripemd160>(d, digest)),
        Algorithm::Sha256_192 => Ok(sign_with_hash::<C, N, Sha256_192>(d, digest)),
        Algorithm::Blake2b512 => Ok(sign_with_hash::<C, N, Blake2b512>(d, digest)),
        Algorithm::Blake2s256 => Ok(sign_with_hash::<C, N, Blake2s256>(d, digest)),
        Algorithm::Keccak224 => Ok(sign_with_hash::<C, N, Keccak224>(d, digest)),
        Algorithm::Keccak256 => Ok(sign_with_hash::<C, N, Keccak256>(d, digest)),
        Algorithm::Keccak384 => Ok(sign_with_hash::<C, N, Keccak384>(d, digest)),
        Algorithm::Keccak512 => Ok(sign_with_hash::<C, N, Keccak512>(d, digest)),
        Algorithm::Shake128 | Algorithm::Shake256 => Err(Error::InvalidDigest),
        // `Algorithm` is non-exhaustive, so the compiler cannot flag a hash
        // added to it later; the test that signs with every fixed-length
        // hash in `Algorithm::ALL` does.
        _ => Err(Error::InvalidDigest),
    }
}

/// The HMAC_DRBG state of RFC 6979, section 3.2, steps b to g, and the
/// candidate loop of step h. K, V, and the HMAC keyed with K are updated in
/// place and wipe themselves, so no stale copy of any is left behind.
struct Generator<D: Digest> {
    k: Zeroizing<D::Output>,
    v: Zeroizing<D::Output>,
    /// HMAC keyed with `k`.
    mac: Hmac<D>,
}

impl<D: Digest> Generator<D> {
    /// Steps b and c: V = 0x01 0x01 ... and K = 0x00 0x00 ..., which holds
    /// nothing secret yet.
    fn new() -> Self {
        let mut generator = Self {
            k: Zeroizing::new(D::ZEROED_OUTPUT),
            v: Zeroizing::new(D::ZEROED_OUTPUT),
            mac: Hmac::default(),
        };
        (*generator.v).as_mut().fill(0x01);
        generator.mac.set_key((*generator.k).as_ref());
        generator
    }

    /// Steps d to g: seeds K and V from `int2octets(x)` and
    /// `bits2octets(h1)`.
    fn seed(&mut self, x: &[u8], h1: &[u8]) {
        for tag in [0x00u8, 0x01] {
            self.update_k(&[&[tag], x, h1]);
            self.update_v();
        }
    }

    /// `K = HMAC_K(V || suffix[0] || suffix[1] || ...)`.
    fn update_k(&mut self, suffix: &[&[u8]]) {
        self.mac.update((*self.v).as_ref());
        for part in suffix {
            self.mac.update(part);
        }
        self.mac.finalize_into(&mut self.k);
        self.mac.set_key((*self.k).as_ref());
    }

    /// `V = HMAC_K(V)`.
    fn update_v(&mut self) {
        self.mac.update((*self.v).as_ref());
        self.mac.finalize_into(&mut self.v);
    }
}

/// Where step h draws its nonce candidates: the generator, or a script in a
/// test that reaches the rejections no published vector does.
trait Candidates {
    /// Step h.2: fills `t` with the next candidate's bytes.
    fn fill(&mut self, t: &mut [u8]);

    /// Step h.3, after a rejected candidate.
    fn reseed(&mut self);
}

impl<D: Digest> Candidates for Generator<D> {
    /// Fills `t` with successive values of V.
    fn fill(&mut self, t: &mut [u8]) {
        for chunk in t.chunks_mut(D::OUTPUT_LEN) {
            self.update_v();
            chunk.copy_from_slice(&(*self.v).as_ref()[..chunk.len()]);
        }
    }

    /// `K = HMAC_K(V || 0x00)` and `V = HMAC_K(V)`.
    fn reseed(&mut self) {
        self.update_k(&[&[0x00]]);
        self.update_v();
    }
}

fn sign_with_hash<C: Params<N>, const N: usize, D: Digest>(
    d: &SecretScalar<C, N>,
    digest: &[u8],
) -> Signature {
    let len = C::CURVE.order_len();
    let e = digest_scalar::<C, N>(digest);
    // int2octets(x) and bits2octets(h1): bits2octets is e at the order length.
    let mut x = [0u8; MAX_LEN];
    let mut h1 = [0u8; MAX_LEN];
    d.write_be_bytes(&mut x[..len]);
    e.write_be_bytes(&mut h1[..len]);
    // K and V on the heap, where the constant-time scan counts them secret:
    // HMAC writes them through pointers it cannot follow to a stack slot.
    let mut generator = Box::new(Generator::<D>::new());
    generator.seed(&x[..len], &h1[..len]);
    x.zeroize();
    h1.zeroize();
    sign_with_candidates::<C, N>(d, &e, &mut *generator)
}

/// Step h: signs `e` with the first candidate from `source` that is in
/// `[1, n - 1]` and gives nonzero `r` and `s`, reseeding after each other one.
fn sign_with_candidates<C: Params<N>, const N: usize>(
    d: &SecretScalar<C, N>,
    e: &Scalar<C, N>,
    source: &mut impl Candidates,
) -> Signature {
    let len = C::CURVE.order_len();
    let mut t = Zeroizing::new([0u8; MAX_LEN]);
    let mut candidate = Zeroizing::new([0u8; MAX_LEN]);
    let mut signature = Signature::empty(C::CURVE);
    loop {
        // T needs qlen bits; bits2int reads only the leftmost qlen, so the
        // first order-length bytes of the RFC's whole-block T suffice.
        source.fill(&mut t[..len]);
        bits2int::<C, N>(&t[..len], &mut candidate[..len]);
        let mut k = SecretScalar::<C, N>::ZERO;
        if k.assign_be_bytes(&candidate[..len]) && sign_with::<C, N>(d, e, &k, &mut signature) {
            return signature;
        }
        source.reseed();
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_hash::Sha256;

    use super::super::curves::P256;
    use super::super::secret::SecretScalar;
    use super::{Candidates, Generator, digest_scalar, sign_with_candidates};

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| *b != b' ').collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// RFC 6979, appendix A.1.2: the K, V, and T values of the walkthrough
    /// over the 163-bit order with SHA-256, through two rejected candidates.
    #[test]
    fn generator_matches_the_rfc_6979_a_1_2_walkthrough() {
        let x = hex("00 9A 4D 67 92 29 5A 7F 73 0F C3 F2 B4 9C BC 0F 62 E8 62 27 2F");
        let h1 = hex("01 79 5E DF 0D 54 DB 76 0F 15 6D 0D AC 04 C0 32 2B 3A 20 42 24");
        let mut generator = Generator::<Sha256>::new();
        generator.seed(&x, &h1);
        assert_eq!(
            generator.k[..],
            hex("0CF2FE96D5619C9EF53CB7417D49D37EA68A4FFED0D7E623E38689289911BD57")
        );
        assert_eq!(
            generator.v[..],
            hex("783457C1CF3148A8F2A9AE73ED472FA98ED9CD925D8E964CE0764DEF3F842B9A")
        );

        let mut t = [0u8; 32];
        generator.fill(&mut t);
        assert_eq!(
            t[..],
            hex("9305A46DE7FF8EB107194DEBD3FD48AA20D5E7656CBE0EA69D2A8D4E7C67314A")
        );
        generator.reseed();
        assert_eq!(
            generator.k[..],
            hex("75CB5C05B2A78C3D81DF12D74D7BE0A0E94AB19815781D4D8E2902A79D0A6699")
        );
        generator.fill(&mut t);
        assert_eq!(
            t[..],
            hex("C70C78608A3B5BE9289BE90EF6E81A9E2C1516D5751D2F75F50033E45F73BDEB")
        );
        generator.reseed();
        let mut short = [0u8; 21];
        generator.fill(&mut short);
        assert_eq!(short[..], hex("475E80E992140567FCC3A50DAB90FE84BCD7BB0363"));
    }

    /// Candidates in the order the script lists them, with every call
    /// recorded.
    struct Script {
        candidates: Vec<Vec<u8>>,
        calls: Vec<&'static str>,
    }

    impl Candidates for Script {
        fn fill(&mut self, t: &mut [u8]) {
            t.copy_from_slice(&self.candidates.remove(0));
            self.calls.push("fill");
        }

        fn reseed(&mut self) {
            self.calls.push("reseed");
        }
    }

    /// Step h's rejections on P-256, which no published vector reaches:
    /// k = n and k = 0 are out of range, and k = 0x22..22 gives s = 0 for
    /// d = 0x11..11 and a digest of -r d mod n. A reseed follows each, and
    /// k = 0x33..33 signs.
    #[test]
    fn rejected_candidates_are_reseeded_until_one_signs() {
        let d = SecretScalar::<P256, 4>::from_be_bytes(&[0x11; 32]).unwrap();
        let e = digest_scalar::<P256, 4>(&hex(
            "f5abebdd21a45dac0ff130feca3ce0bfcc389bbc8ad123e7df25ca7851b12d48",
        ));
        let mut script = Script {
            candidates: vec![
                hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
                vec![0x00; 32],
                vec![0x22; 32],
                vec![0x33; 32],
            ],
            calls: Vec::new(),
        };
        let signature = sign_with_candidates::<P256, 4>(&d, &e, &mut script);
        assert_eq!(
            signature.r(),
            hex("51a7580833898ea1b183cbd7350a4099078c6ef1c1e18e970cd7683035f25e7d")
        );
        assert_eq!(
            signature.s(),
            hex("d3c44179e79fc5d88dce7d9d49cb8b709fb8ff8bc1613a690654f914f641107f")
        );
        assert_eq!(
            script.calls,
            ["fill", "reseed", "fill", "reseed", "fill", "reseed", "fill"]
        );
    }
}
