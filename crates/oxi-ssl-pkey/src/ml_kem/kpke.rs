//! The functions G, H, J and PRF (FIPS 203 section 4.1) and the K-PKE
//! component scheme (section 5), written once for module rank K.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_hash::{Digest, Sha3_256, Sha3_512, Shake256, Xof, XofReader};
use zeroize::Zeroizing;

use super::poly::{Accumulator, ENCODED12_LEN, Poly};

/// The FIPS 203 Table 2 parameters of the set with module rank K.
/// ML-KEM-512, ML-KEM-768 and ML-KEM-1024 have k = 2, 3 and 4, and k fixes
/// the rest.
pub(super) struct Rank<const K: usize>;

impl<const K: usize> Rank<K> {
    const ETA1: usize = if K == 2 { 3 } else { 2 };
    const ETA2: usize = 2;
    const DU: usize = if K == 4 { 11 } else { 10 };
    const DV: usize = if K == 4 { 5 } else { 4 };
    /// The lengths of FIPS 203 Table 3.
    pub(super) const ENCAPSULATION_KEY_LEN: usize = 384 * K + 32;
    pub(super) const DECAPSULATION_KEY_LEN: usize = 768 * K + 96;
    pub(super) const CIPHERTEXT_LEN: usize = 32 * (Self::DU * K + Self::DV);
}

/// H (equation 4.4): SHA3-256.
pub(super) fn h(input: &[u8]) -> [u8; 32] {
    Sha3_256::digest(input)
}

/// J (equation 4.4) of z ‖ c: SHAKE256 with 32 bytes of output.
pub(super) fn j(z: &[u8; 32], c: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut xof = Shake256::default();
    xof.update(z);
    xof.update(c);
    let mut out = Zeroizing::new([0u8; 32]);
    xof.finalize_xof().read(&mut *out);
    out
}

/// G (equation 4.5) of the concatenated `parts`: SHA3-512, split into its
/// two 32-byte halves.
pub(super) fn g(parts: &[&[u8]]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut sha = Sha3_512::default();
    for part in parts {
        sha.update(part);
    }
    let digest = Zeroizing::new(sha.finalize());
    let (mut a, mut b) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    a.copy_from_slice(&digest[..32]);
    b.copy_from_slice(&digest[32..]);
    (a, b)
}

/// SamplePolyCBD_η(PRF_η(seed, nonce)): PRF (equation 4.3) is SHAKE256 of
/// seed ‖ nonce with 64η bytes of output.
fn sample_noise(eta: usize, seed: &[u8; 32], nonce: usize) -> Poly {
    let mut xof = Shake256::default();
    xof.update(seed);
    xof.update(&[nonce as u8]);
    let mut buffer = Zeroizing::new([0u8; 64 * 3]);
    let prf = &mut buffer[..64 * eta];
    xof.finalize_xof().read(prf);
    Poly::sample_cbd(eta, prf)
}

/// Σ_j Â[i, j] ∘ v[j], row i of Â ∘ v, with Â[i, j] = SampleNTT(ρ ‖ j ‖ i)
/// drawn as it is used. With `transpose` it is row i of Âᵀ ∘ v, whose entries
/// are Â[j, i].
fn matrix_row<const K: usize>(rho: &[u8; 32], i: usize, v: &[Poly; K], transpose: bool) -> Poly {
    let mut sum = Accumulator::new();
    for (j, vj) in v.iter().enumerate() {
        let (row, column) = if transpose { (j, i) } else { (i, j) };
        sum.add_product(&Poly::sample_ntt(rho, column as u8, row as u8), vj);
    }
    sum.reduce()
}

/// t̂ and ρ, the encryption key, and ŝ, the decryption key, from
/// K-PKE.KeyGen (Algorithm 13) before ByteEncode12.
pub(super) struct KeyGenOutput {
    pub(super) t_hat: Box<[Poly]>,
    pub(super) rho: [u8; 32],
    pub(super) s_hat: Box<[Poly]>,
}

/// K-PKE.KeyGen (Algorithm 13).
pub(super) fn key_gen<const K: usize>(d: &[u8; 32]) -> KeyGenOutput {
    let (rho, sigma) = g(&[d, &[K as u8]]);
    let eta1 = Rank::<K>::ETA1;
    let mut s_hat: [Poly; K] = core::array::from_fn(|i| sample_noise(eta1, &sigma, i));
    let mut e_hat: [Poly; K] = core::array::from_fn(|i| sample_noise(eta1, &sigma, K + i));
    for p in s_hat.iter_mut().chain(&mut e_hat) {
        p.ntt();
    }
    let mut t_hat: [Poly; K] = core::array::from_fn(|i| matrix_row(&rho, i, &s_hat, false));
    for (t, e) in t_hat.iter_mut().zip(&e_hat) {
        *t += e;
    }
    KeyGenOutput {
        t_hat: Box::new(t_hat),
        rho: *rho,
        s_hat: Box::new(s_hat),
    }
}

/// K-PKE.Encrypt (Algorithm 14), with the encryption key already decoded
/// into the k polynomials of t̂ and ρ. Writes the ciphertext into `c`, which
/// is `Rank::<K>::CIPHERTEXT_LEN` bytes.
pub(super) fn encrypt<const K: usize>(
    t_hat: &[Poly],
    rho: &[u8; 32],
    m: &[u8; 32],
    r: &[u8; 32],
    c: &mut [u8],
) {
    let (eta1, eta2, du, dv) = (
        Rank::<K>::ETA1,
        Rank::<K>::ETA2,
        Rank::<K>::DU,
        Rank::<K>::DV,
    );
    let mut y_hat: [Poly; K] = core::array::from_fn(|i| sample_noise(eta1, r, i));
    let e1: [Poly; K] = core::array::from_fn(|i| sample_noise(eta2, r, K + i));
    let e2 = sample_noise(eta2, r, 2 * K);
    for y in &mut y_hat {
        y.ntt();
    }
    let (c1, c2) = c.split_at_mut(32 * du * K);
    for (i, (e1, c1)) in e1.iter().zip(c1.chunks_exact_mut(32 * du)).enumerate() {
        let mut u = matrix_row(rho, i, &y_hat, true);
        u.inverse_ntt();
        u += e1;
        u.compress_encode(du, c1);
    }
    let mut sum = Accumulator::new();
    for (t, y) in t_hat.iter().zip(&y_hat) {
        sum.add_product(t, y);
    }
    let mut v = sum.reduce();
    v.inverse_ntt();
    v += &e2;
    v += &Poly::decode_decompress(m, 1);
    v.compress_encode(dv, c2);
}

/// K-PKE.Decrypt (Algorithm 15), with the decryption key already decoded
/// into the k polynomials of ŝ. `c` is `Rank::<K>::CIPHERTEXT_LEN` bytes.
pub(super) fn decrypt<const K: usize>(s_hat: &[Poly], c: &[u8]) -> Zeroizing<[u8; 32]> {
    let (du, dv) = (Rank::<K>::DU, Rank::<K>::DV);
    let (c1, c2) = c.split_at(32 * du * K);
    let mut sum = Accumulator::new();
    for (s, c1) in s_hat.iter().zip(c1.chunks_exact(32 * du)) {
        let mut u = Poly::decode_decompress(c1, du);
        u.ntt();
        sum.add_product(s, &u);
    }
    let mut s_u = sum.reduce();
    s_u.inverse_ntt();
    let mut w = Poly::decode_decompress(c2, dv);
    w -= &s_u;
    let mut m = Zeroizing::new([0u8; 32]);
    w.compress_encode(1, &mut *m);
    m
}

/// ByteEncode12 of each polynomial, appended to `out`.
pub(super) fn encode12_into(polys: &[Poly], out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + ENCODED12_LEN * polys.len(), 0);
    let encodings = out[start..].as_chunks_mut::<ENCODED12_LEN>().0;
    for (p, bytes) in polys.iter().zip(encodings) {
        p.encode12(bytes);
    }
}
