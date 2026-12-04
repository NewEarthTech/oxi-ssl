//! Deterministic ECDSA nonces (RFC 6979, section 3.2; FIPS 186-5, section
//! 6.3.2), generated with HMAC over the hash that made the digest.

use oxi_ssl_hash::{
    Algorithm, Digest, Hmac, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384,
    Sha512, Sha512_224, Sha512_256,
};
use zeroize::{Zeroize, Zeroizing};

use super::Error;
use super::curves::Params;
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
        Algorithm::Shake128 | Algorithm::Shake256 => Err(Error::InvalidDigest),
        // `Algorithm` is non-exhaustive, so the compiler cannot flag a hash
        // added to it later; the test that signs with every fixed-length
        // hash in `Algorithm::ALL` does.
        _ => Err(Error::InvalidDigest),
    }
}

/// The HMAC_DRBG state of RFC 6979, section 3.2, steps b to g, and the
/// candidate loop of step h. K and V are updated in place, so no stale copy
/// of either is left behind.
struct Generator<D: Digest> {
    k: D::Output,
    v: D::Output,
}

impl<D: Digest> Generator<D> {
    /// Steps b to g: seeds K and V from `int2octets(x)` and
    /// `bits2octets(h1)`.
    fn new(x: &[u8], h1: &[u8]) -> Self {
        let filled = |byte| {
            let mut out = D::digest(&[]);
            out.as_mut().fill(byte);
            out
        };
        let mut state = Self {
            k: filled(0x00),
            v: filled(0x01),
        };
        for tag in [0x00u8, 0x01] {
            state.update_k(&[&[tag], x, h1]);
            state.update_v();
        }
        state
    }

    /// `K = HMAC_K(V || suffix[0] || suffix[1] || ...)`.
    fn update_k(&mut self, suffix: &[&[u8]]) {
        let mut mac = Hmac::<D>::new(self.k.as_ref());
        mac.update(self.v.as_ref());
        for part in suffix {
            mac.update(part);
        }
        self.k = mac.finalize();
    }

    /// `V = HMAC_K(V)`.
    fn update_v(&mut self) {
        let mut mac = Hmac::<D>::new(self.k.as_ref());
        mac.update(self.v.as_ref());
        self.v = mac.finalize();
    }

    /// Step h.2: fills `t` with successive values of V.
    fn fill(&mut self, t: &mut [u8]) {
        for chunk in t.chunks_mut(D::OUTPUT_LEN) {
            self.update_v();
            chunk.copy_from_slice(&self.v.as_ref()[..chunk.len()]);
        }
    }

    /// Step h.3 after a rejected candidate: `K = HMAC_K(V || 0x00)` and
    /// `V = HMAC_K(V)`.
    fn reseed(&mut self) {
        self.update_k(&[&[0x00]]);
        self.update_v();
    }
}

impl<D: Digest> Drop for Generator<D> {
    fn drop(&mut self) {
        self.k.as_mut().zeroize();
        self.v.as_mut().zeroize();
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
    let mut generator = Generator::<D>::new(&x[..len], &h1[..len]);
    x.zeroize();
    h1.zeroize();
    let mut t = Zeroizing::new([0u8; MAX_LEN]);
    let mut candidate = Zeroizing::new([0u8; MAX_LEN]);
    loop {
        // T needs qlen bits; bits2int reads only the leftmost qlen, so the
        // first order-length bytes of the RFC's whole-block T suffice.
        generator.fill(&mut t[..len]);
        bits2int::<C, N>(&t[..len], &mut candidate[..len]);
        let signature = SecretScalar::<C, N>::from_be_bytes(&candidate[..len])
            .and_then(|k| sign_with::<C, N>(d, &e, &k));
        if let Some(signature) = signature {
            return signature;
        }
        generator.reseed();
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_hash::Sha256;

    use super::Generator;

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
        let mut generator = Generator::<Sha256>::new(&x, &h1);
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
}
