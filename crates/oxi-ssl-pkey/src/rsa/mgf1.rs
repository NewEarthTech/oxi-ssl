//! MGF1 (RFC 8017 B.2.1), the mask generation function of PSS and OAEP.

use oxi_ssl_hash::{
    Algorithm, Blake2b512, Blake2s256, Digest, Keccak224, Keccak256, Keccak384, Keccak512, Md5,
    Md5Sha1, Ripemd160, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha256_192,
    Sha384, Sha512, Sha512_224, Sha512_256,
};
use zeroize::Zeroizing;

use super::Error;

/// XORs the first `out.len()` bytes of MGF1 over `seed` with `algorithm`
/// into `out`.
///
/// Each block of the mask is hashed into a buffer that is wiped when the
/// call returns, and the hash state wipes itself, so no copy of the mask
/// outlives the call. `seed` and `out` must not overlap, which the borrows
/// ensure.
///
/// # Errors
///
/// [`Error::UnsupportedDigest`] for SHAKE128 and SHAKE256, which OpenSSL
/// refuses in MGF1.
pub(super) fn mgf1_xor(algorithm: Algorithm, seed: &[u8], out: &mut [u8]) -> Result<(), Error> {
    match algorithm {
        Algorithm::Sha1 => xor_mask::<Sha1>(seed, out),
        Algorithm::Sha224 => xor_mask::<Sha224>(seed, out),
        Algorithm::Sha256 => xor_mask::<Sha256>(seed, out),
        Algorithm::Sha384 => xor_mask::<Sha384>(seed, out),
        Algorithm::Sha512 => xor_mask::<Sha512>(seed, out),
        Algorithm::Sha512_224 => xor_mask::<Sha512_224>(seed, out),
        Algorithm::Sha512_256 => xor_mask::<Sha512_256>(seed, out),
        Algorithm::Sha3_224 => xor_mask::<Sha3_224>(seed, out),
        Algorithm::Sha3_256 => xor_mask::<Sha3_256>(seed, out),
        Algorithm::Sha3_384 => xor_mask::<Sha3_384>(seed, out),
        Algorithm::Sha3_512 => xor_mask::<Sha3_512>(seed, out),
        Algorithm::Sha256_192 => xor_mask::<Sha256_192>(seed, out),
        Algorithm::Md5 => xor_mask::<Md5>(seed, out),
        Algorithm::Md5Sha1 => xor_mask::<Md5Sha1>(seed, out),
        Algorithm::Ripemd160 => xor_mask::<Ripemd160>(seed, out),
        Algorithm::Blake2b512 => xor_mask::<Blake2b512>(seed, out),
        Algorithm::Blake2s256 => xor_mask::<Blake2s256>(seed, out),
        Algorithm::Keccak224 => xor_mask::<Keccak224>(seed, out),
        Algorithm::Keccak256 => xor_mask::<Keccak256>(seed, out),
        Algorithm::Keccak384 => xor_mask::<Keccak384>(seed, out),
        Algorithm::Keccak512 => xor_mask::<Keccak512>(seed, out),
        _ => return Err(Error::UnsupportedDigest(algorithm)),
    }
    Ok(())
}

/// MGF1 with the hash `D`, XORed into `out`. The counter is 32 bits; RSA's
/// masks need at most `16384 / 8` bytes, far below `2^32` blocks.
fn xor_mask<D: Digest>(seed: &[u8], out: &mut [u8]) {
    let mut hasher = D::default();
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    for (counter, chunk) in (0u32..).zip(out.chunks_mut(D::OUTPUT_LEN)) {
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        hasher.finalize_into(&mut block);
        for (byte, mask) in chunk.iter_mut().zip((*block).as_ref()) {
            *byte ^= mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use oxi_ssl_hash::Hasher;

    /// MGF1 by its definition, one hash per block through [`Hasher`].
    fn reference(algorithm: Algorithm, seed: &[u8], len: usize) -> alloc::vec::Vec<u8> {
        let mut out = vec![];
        for counter in 0u32.. {
            if out.len() >= len {
                break;
            }
            let mut hasher = Hasher::new(algorithm);
            hasher.update(seed);
            hasher.update(&counter.to_be_bytes());
            let mut block = vec![0u8; algorithm.output_len()];
            hasher
                .finalize_into(&mut block)
                .unwrap_or_else(|err| panic!("{err}"));
            out.extend_from_slice(&block);
        }
        out.truncate(len);
        out
    }

    #[test]
    fn every_fixed_length_hash_masks_as_defined() {
        let seed = [0x5au8; 37];
        for &algorithm in Algorithm::ALL {
            let mut out = vec![0u8; 131];
            let result = mgf1_xor(algorithm, &seed, &mut out);
            if algorithm.is_xof() {
                assert_eq!(result, Err(Error::UnsupportedDigest(algorithm)));
                assert!(out.iter().all(|&byte| byte == 0));
                continue;
            }
            assert_eq!(result, Ok(()));
            assert_eq!(
                out,
                reference(algorithm, &seed, 131),
                "{}",
                algorithm.name()
            );
        }
    }

    #[test]
    fn the_mask_is_xored_into_what_is_there() {
        let mut out = vec![0xa5u8; 40];
        assert_eq!(mgf1_xor(Algorithm::Sha256, b"seed", &mut out), Ok(()));
        let mask = reference(Algorithm::Sha256, b"seed", 40);
        let expected: alloc::vec::Vec<u8> = mask.iter().map(|byte| byte ^ 0xa5).collect();
        assert_eq!(out, expected);
    }
}
