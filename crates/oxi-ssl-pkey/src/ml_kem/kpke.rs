//! The functions G, H, J and PRF (FIPS 203 section 4.1) and the K-PKE
//! component scheme (section 5), written once for module rank K.
//!
//! Every secret is written in place into memory that wipes itself when it
//! drops: the caller's buffers for the outputs of G and J, and for the rest
//! a vector built by [`Poly::zeros`] or the [`Scratch`] of the operation, on
//! the heap. No function returns a secret or takes one by value.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_hash::{Digest, Sha3_256, Sha3_512, Shake256, Xof, XofReader};
use zeroize::{Zeroize, Zeroizing};

use super::poly::{Accumulator, ENCODED12_LEN, Poly, Width};

/// The FIPS 203 Table 2 parameters of the set with module rank K.
/// ML-KEM-512, ML-KEM-768 and ML-KEM-1024 have k = 2, 3 and 4, and k fixes
/// the rest.
pub(super) struct Rank<const K: usize>;

impl<const K: usize> Rank<K> {
    const ETA1: usize = if K == 2 { 3 } else { 2 };
    const ETA2: usize = 2;
    const DU: Width = if K == 4 { Width::Eleven } else { Width::Ten };
    const DV: Width = if K == 4 { Width::Five } else { Width::Four };
    /// The lengths of FIPS 203 Table 3.
    pub(super) const ENCAPSULATION_KEY_LEN: usize = 384 * K + 32;
    pub(super) const DECAPSULATION_KEY_LEN: usize = 768 * K + 96;
    pub(super) const CIPHERTEXT_LEN: usize = 32 * (Self::DU as usize * K + Self::DV as usize);
}

/// H (equation 4.4): SHA3-256.
pub(super) fn h(input: &[u8]) -> [u8; 32] {
    Sha3_256::digest(input)
}

/// J (equation 4.4) of z ‖ c into `out`: SHAKE256 with 32 bytes of output.
pub(super) fn j(z: &[u8; 32], c: &[u8], out: &mut [u8; 32]) {
    let mut xof = Shake256::default();
    xof.update(z);
    xof.update(c);
    xof.finalize_xof().read(out);
}

/// G (equation 4.5) of the concatenated `parts` into `out`: SHA3-512, as
/// its two 32-byte halves.
///
/// SHA-3 returns its digest by value, so the copy it returns is wiped here
/// once it is in `out`.
pub(super) fn g(parts: &[&[u8]], out: &mut [[u8; 32]; 2]) {
    let mut sha = Sha3_512::default();
    for part in parts {
        sha.update(part);
    }
    let mut digest = sha.finalize();
    out.as_flattened_mut().copy_from_slice(&digest);
    digest.zeroize();
}

/// The working memory of one K-PKE operation, in one heap allocation that
/// wipes itself on drop: the PRF output, a sum of products, and two
/// polynomials.
struct Scratch {
    prf: Zeroizing<[u8; 64 * 3]>,
    sum: Accumulator,
    polys: [Poly; 2],
}

impl Scratch {
    fn new() -> Box<Self> {
        Box::new(Self {
            prf: Zeroizing::new([0; 64 * 3]),
            sum: Accumulator::new(),
            polys: [Poly::zero(), Poly::zero()],
        })
    }
}

/// SamplePolyCBD_η(PRF_η(seed, nonce)) into `poly`: PRF (equation 4.3) is
/// SHAKE256 of seed ‖ nonce with 64η bytes of output, read into `prf`.
fn sample_noise(
    prf: &mut [u8; 64 * 3],
    poly: &mut Poly,
    eta: usize,
    seed: &[u8; 32],
    nonce: usize,
) {
    let mut xof = Shake256::default();
    xof.update(seed);
    xof.update(&[nonce as u8]);
    let output = &mut prf[..64 * eta];
    xof.finalize_xof().read(output);
    poly.sample_cbd(eta, output);
}

/// The k × k matrix Â, Â[i, j] = SampleNTT(ρ ‖ j ‖ i) at index ik + j.
/// Section 3.3 lets a key keep Â, which is public, rather than sample it
/// again for each Encrypt.
pub(super) fn sample_matrix<const K: usize>(rho: &[u8; 32]) -> Box<[Poly]> {
    let mut a_hat = Poly::zeros(K * K);
    for (n, entry) in a_hat.iter_mut().enumerate() {
        entry.sample_ntt(rho, (n % K) as u8, (n / K) as u8);
    }
    a_hat
}

/// Σ_j Â[i, j] ∘ v[j], row i of Â ∘ v, into `out`, for Â from
/// [`sample_matrix`]. With `transpose` it is row i of Âᵀ ∘ v, whose entries
/// are Â[j, i].
fn matrix_row<const K: usize>(
    sum: &mut Accumulator,
    a_hat: &[Poly],
    i: usize,
    v: &[Poly],
    transpose: bool,
    out: &mut Poly,
) {
    for (j, vj) in v.iter().enumerate() {
        let (row, column) = if transpose { (j, i) } else { (i, j) };
        sum.add_product(&a_hat[row * K + column], vj);
    }
    sum.drain_into(out);
}

/// t̂ and ρ, the encryption key, Â from ρ, and ŝ, the decryption key, from
/// K-PKE.KeyGen (Algorithm 13) before ByteEncode12.
pub(super) struct KeyGenOutput {
    pub(super) t_hat: Box<[Poly]>,
    pub(super) rho: [u8; 32],
    pub(super) a_hat: Box<[Poly]>,
    pub(super) s_hat: Box<[Poly]>,
}

/// K-PKE.KeyGen (Algorithm 13) of the 32-byte seed `d`. ŝ is sampled and
/// transformed in its own allocation, and each polynomial of ê in the
/// scratch, then added to t̂.
pub(super) fn key_gen<const K: usize>(d: &[u8]) -> KeyGenOutput {
    let mut rho_sigma = Box::new(Zeroizing::new([[0u8; 32]; 2]));
    g(&[d, &[K as u8]], &mut rho_sigma);
    let [rho, sigma] = &**rho_sigma;
    let eta1 = Rank::<K>::ETA1;
    let a_hat = sample_matrix::<K>(rho);
    let mut s_hat = Poly::zeros(K);
    let mut t_hat = Poly::zeros(K);
    let mut scratch = Scratch::new();
    let Scratch {
        prf,
        sum,
        polys: [e, _],
    } = &mut *scratch;
    for (i, s) in s_hat.iter_mut().enumerate() {
        sample_noise(prf, s, eta1, sigma, i);
        s.ntt();
    }
    for (i, t) in t_hat.iter_mut().enumerate() {
        matrix_row::<K>(sum, &a_hat, i, &s_hat, false, t);
        sample_noise(prf, e, eta1, sigma, K + i);
        e.ntt();
        *t += e;
    }
    KeyGenOutput {
        t_hat,
        rho: *rho,
        a_hat,
        s_hat,
    }
}

/// K-PKE.Encrypt (Algorithm 14), with the encryption key already decoded
/// into the k polynomials of t̂ and expanded into Â. Writes the ciphertext
/// into `c`, which is `Rank::<K>::CIPHERTEXT_LEN` bytes.
pub(super) fn encrypt<const K: usize>(
    t_hat: &[Poly],
    a_hat: &[Poly],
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
    let mut y_hat = Poly::zeros(K);
    let mut scratch = Scratch::new();
    let Scratch {
        prf,
        sum,
        polys: [u, noise],
    } = &mut *scratch;
    for (i, y) in y_hat.iter_mut().enumerate() {
        sample_noise(prf, y, eta1, r, i);
        y.ntt();
    }
    let (c1, c2) = c.split_at_mut(32 * du as usize * K);
    for (i, c1) in c1.chunks_exact_mut(32 * du as usize).enumerate() {
        matrix_row::<K>(sum, a_hat, i, &y_hat, true, u);
        u.inverse_ntt();
        sample_noise(prf, noise, eta2, r, K + i);
        *u += noise;
        u.compress_encode(du, c1);
    }
    let v = u;
    for (t, y) in t_hat.iter().zip(y_hat.iter()) {
        sum.add_product(t, y);
    }
    sum.drain_into(v);
    v.inverse_ntt();
    sample_noise(prf, noise, eta2, r, 2 * K);
    *v += noise;
    noise.decode_decompress(m, Width::One);
    *v += noise;
    v.compress_encode(dv, c2);
}

/// K-PKE.Decrypt (Algorithm 15) into `m`, with the decryption key already
/// decoded into the k polynomials of ŝ. `c` is `Rank::<K>::CIPHERTEXT_LEN`
/// bytes.
pub(super) fn decrypt<const K: usize>(s_hat: &[Poly], c: &[u8], m: &mut [u8; 32]) {
    let (du, dv) = (Rank::<K>::DU, Rank::<K>::DV);
    let (c1, c2) = c.split_at(32 * du as usize * K);
    let mut scratch = Scratch::new();
    let Scratch {
        sum, polys: [u, w], ..
    } = &mut *scratch;
    for (s, c1) in s_hat.iter().zip(c1.chunks_exact(32 * du as usize)) {
        u.decode_decompress(c1, du);
        u.ntt();
        sum.add_product(s, u);
    }
    sum.drain_into(u);
    u.inverse_ntt();
    w.decode_decompress(c2, dv);
    *w -= u;
    w.compress_encode(Width::One, m);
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
