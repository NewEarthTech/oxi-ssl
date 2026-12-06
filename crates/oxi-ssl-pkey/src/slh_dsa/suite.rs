//! The hash functions H_msg, PRF, PRF_msg, F, H and T_l (FIPS 205 section
//! 4.1), instantiated with SHAKE256 (section 11.1) or SHA-2 (section 11.2).
//!
//! A message reaches PRF_msg and H_msg as a list of pieces hashed back to
//! back, so that the external functions can sign `0 ‖ len(ctx) ‖ ctx ‖ M`
//! without copying M.
//!
//! WOTS+ chains and FORS leaves are many independent runs of PRF and F, and
//! [`Suite::runs`] takes them together. The SHA-2 instantiation hashes four
//! at a time, one per lane of [`oxi_ssl_hash::sha256::compress`], the
//! parallelism across chains and leaves that vectorized SPHINCS+
//! implementations use (Bernstein, Hülsing, Kölbl, Niederhagen, Rijneveld
//! and Schwabe, "The SPHINCS+ Signature Framework", ACM CCS 2019).

use alloc::boxed::Box;

use oxi_ssl_hash::{Digest, Hmac, Shake256, Xof, XofReader, keccak_f1600, sha256};
use zeroize::Zeroizing;

use super::address::Address;
use super::params::MAX_LEN;

/// One run of F (Algorithm 5) on one value: `steps` calls, call `s` at
/// `adrs` with hash address `first + s`, after PRF(PK.seed, SK.seed, `prf`)
/// has set the value when it starts from a secret. The hash address and
/// the FORS tree index share ADRS word 7, so a FORS leaf is a run of one
/// step whose `first` is its tree index.
#[derive(Clone, Copy)]
pub(super) struct Run {
    pub(super) prf: Option<Address>,
    pub(super) adrs: Address,
    pub(super) first: u32,
    pub(super) steps: u32,
}

/// One instantiation of the six functions for n = `N` bytes, keyed by
/// PK.seed.
pub(super) trait Suite<const N: usize>: Sized {
    /// The functions for the key whose public seed is `pk_seed`.
    fn new(pk_seed: &[u8; N]) -> Self;

    /// PRF(PK.seed, SK.seed, ADRS), written into `out`. The output is
    /// secret, so it goes straight to where the caller keeps it.
    fn prf(&self, adrs: Address, sk_seed: &[u8; N], out: &mut [u8; N]);

    /// F(PK.seed, ADRS, x), written over `x`. WOTS+ chains run in place,
    /// so a secret chain value is never copied out of its slot.
    fn f(&self, adrs: Address, x: &mut [u8; N]);

    /// H(PK.seed, ADRS, left ‖ right).
    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N];

    /// T_l(PK.seed, ADRS, nodes), where l is `nodes.len()`.
    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N];

    /// PRF_msg(SK.prf, opt_rand, M), with M the concatenation of `message`.
    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N];

    /// H_msg(R, PK.seed, PK.root, M) into `out`, which is m bytes long.
    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]);

    /// Run `run(i)` on `values[i]` for every i, in place. A run with a PRF
    /// address first sets its value to PRF(PK.seed, `sk_seed`, ADRS); with
    /// no `sk_seed` it starts from the value given. The runs are
    /// independent, so an instantiation may interleave them, and a secret
    /// value reaches `values` only when its run has ended.
    #[inline(never)]
    fn runs(&self, sk_seed: Option<&[u8; N]>, values: &mut [[u8; N]], run: impl Fn(usize) -> Run) {
        one_by_one(self, sk_seed, values, run);
    }

    /// T_l of several node lists: `out[i]` = T(PK.seed, `adrs(i)`, list
    /// `i`), where `nodes` holds the `out.len()` lists back to back, all of
    /// one length l.
    fn ts(&self, adrs: impl Fn(usize) -> Address, nodes: &[[u8; N]], out: &mut [[u8; N]]) {
        each_t(self, adrs, nodes, out);
    }
}

/// [`Suite::ts`] one list at a time.
fn each_t<S: Suite<N>, const N: usize>(
    suite: &S,
    adrs: impl Fn(usize) -> Address,
    nodes: &[[u8; N]],
    out: &mut [[u8; N]],
) {
    let Some(len) = nodes.len().checked_div(out.len()).filter(|&len| len > 0) else {
        return;
    };
    for (index, (node, list)) in out.iter_mut().zip(nodes.chunks_exact(len)).enumerate() {
        *node = suite.t(adrs(index), list);
    }
}

/// [`Suite::runs`] one value at a time, with PRF and F.
fn one_by_one<S: Suite<N>, const N: usize>(
    suite: &S,
    sk_seed: Option<&[u8; N]>,
    values: &mut [[u8; N]],
    run: impl Fn(usize) -> Run,
) {
    for (index, value) in values.iter_mut().enumerate() {
        let Run {
            prf,
            mut adrs,
            first,
            steps,
        } = run(index);
        if let (Some(prf), Some(sk_seed)) = (prf, sk_seed) {
            suite.prf(prf, sk_seed, value);
        }
        for hash in first..first + steps {
            adrs.set_hash(hash);
            suite.f(adrs, value);
        }
    }
}

/// The SHA-2 instantiation. `L` is SHA-256 for security category 1 (section
/// 11.2.1) and SHA-512 for categories 3 and 5 (section 11.2.2); F and PRF
/// use SHA-256 in every category.
///
/// Every F, H, T_l and PRF input starts with the block `PK.seed ‖ toByte(0,
/// block − n)`, so `midstate` and `large` have compressed that block once.
/// F and PRF, and H in category 1, are then one more SHA-256 block, which
/// is laid out in place as words ([`fill`]) and compressed from
/// `midstate`; T_l, and H in categories 3 and 5, clone `large`.
pub(super) struct Sha2<L> {
    /// SHA-256's chaining value after the block `PK.seed ‖ toByte(0, 64 −
    /// n)`. It derives from PK.seed alone, so it is public.
    midstate: [u32; 8],
    large: L,
}

/// The lanes of SHA-256 that [`Sha2::runs`] hashes at once: four 32-bit
/// words fill one SSE2 or NEON register.
const LANES: usize = 4;

/// The most runs [`Sha2::runs`] puts in longest-first order: every chain of
/// four WOTS+ key pairs. The runs of a larger call past these start in
/// their own order.
const MAX_ORDERED: usize = 4 * MAX_LEN;

/// The words of an n-byte node, big-endian, as SHA-256 reads them.
fn words<const N: usize>(node: &[u8; N]) -> impl Iterator<Item = u32> + '_ {
    node.as_chunks::<4>()
        .0
        .iter()
        .map(|bytes| u32::from_be_bytes(*bytes))
}

/// Lays out the words SHA-256 reads, after the block `PK.seed ‖ toByte(0,
/// 64 − n)`, of `ADRS_c ‖ M` with M given as big-endian words, calling
/// `put(i, word)` for word i: ADRS_c's 22 bytes, then M, which starts two
/// bytes into a word, then the padding of FIPS 180-4 section 5.1.1, to the
/// end of the last block. F and PRF hash n bytes and H in category 1 hashes
/// 2n = 32, which end in the first block (words 0 to 15); T_l takes more.
fn lay_out(adrs: Address, message: impl Iterator<Item = u32>, mut put: impl FnMut(usize, u32)) {
    let [w0, w1, w2, w3, w4, mut carry] = adrs.compressed_words();
    for (at, word) in [w0, w1, w2, w3, w4].into_iter().enumerate() {
        put(at, word);
    }
    let mut at = 5;
    for word in message {
        put(at, carry | (word >> 16));
        carry = word << 16;
        at += 1;
    }
    put(at, carry | 0x8000);
    let bits = (64 + 22 + 4 * (at - 5) as u32) * 8;
    // Zeros up to the 64-bit length, whose high word is zero as well.
    let end = (at + 3).next_multiple_of(16);
    for zero in at + 1..end - 1 {
        put(zero, 0);
    }
    put(end - 1, bits);
}

/// [`lay_out`] into lane `lane` of `block`, for a message that ends in one
/// block.
fn fill<const LANES_: usize>(
    block: &mut [[u32; LANES_]; 16],
    lane: usize,
    adrs: Address,
    message: impl Iterator<Item = u32>,
) {
    lay_out(adrs, message, |at, word| block[at][lane] = word);
}

/// Trunc_n of the digest in lane `lane` of `state`, into `out`.
fn output<const LANES_: usize, const N: usize>(
    state: &[[u32; LANES_]; 8],
    lane: usize,
    out: &mut [u8; N],
) {
    for (bytes, row) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *bytes = row[lane].to_be_bytes();
    }
}

impl<L> Sha2<L> {
    /// SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRS_c ‖ M) for M the words of
    /// `message`, which end in one block, into `state`, which the caller
    /// owns and wipes. The block is wiped here.
    fn one_block(
        &self,
        adrs: Address,
        message: impl Iterator<Item = u32>,
        state: &mut [[u32; 1]; 8],
    ) {
        let mut block = Zeroizing::new([[0u32; 1]; 16]);
        fill(&mut block, 0, adrs, message);
        *state = self.midstate.map(|word| [word]);
        sha256::compress(state, &mut block);
    }
}

/// What a lane of [`Sha2::runs`] hashes next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    /// Nothing: the lane has no run.
    Idle,
    /// PRF at the given address, which makes the run's secret start value.
    Prf(Address),
    /// The first F call on a value given in the caller's slot.
    Given,
    /// The next F call on the lane's last output.
    Chained,
}

/// The run a lane of [`Sha2::runs`] works on: public bookkeeping only.
#[derive(Clone, Copy)]
struct Lane {
    input: Input,
    /// The index of the run's value.
    value: usize,
    /// The address of the next F call.
    adrs: Address,
    /// The hash address of the next F call.
    hash: u32,
    /// F calls still to make.
    steps: u32,
}

impl Lane {
    const IDLE: Self = Self {
        input: Input::Idle,
        value: 0,
        adrs: Address::new(0, 0),
        hash: 0,
        steps: 0,
    };

    /// The lane for `run` on value `value`, idle when the run has nothing
    /// to compute.
    fn start(value: usize, run: Run, prf: bool) -> Self {
        let input = match run.prf {
            Some(adrs) if prf => Input::Prf(adrs),
            _ if run.steps == 0 => Input::Idle,
            _ => Input::Given,
        };
        let mut adrs = run.adrs;
        adrs.set_hash(run.first);
        Self {
            input,
            value,
            adrs,
            hash: run.first,
            steps: run.steps,
        }
    }

    /// Moves past the hash just computed, and says whether the run ended
    /// with it.
    fn advance(&mut self) -> bool {
        match self.input {
            Input::Idle => return false,
            Input::Prf(_) => {}
            Input::Given | Input::Chained => {
                self.steps -= 1;
                self.hash += 1;
                self.adrs.set_hash(self.hash);
            }
        }
        if self.steps == 0 {
            self.input = Input::Idle;
            true
        } else {
            self.input = Input::Chained;
            false
        }
    }
}

impl<L: Digest, const N: usize> Suite<N> for Sha2<L> {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut midstate = sha256::IV.map(|word| [word]);
        let mut block = [[0u32; 1]; 16];
        for (row, word) in block.iter_mut().zip(words(pk_seed)) {
            *row = [word];
        }
        sha256::compress(&mut midstate, &mut block);
        Self {
            midstate: midstate.map(|[word]| word),
            large: seeded(pk_seed),
        }
    }

    #[inline(never)]
    fn prf(&self, adrs: Address, sk_seed: &[u8; N], out: &mut [u8; N]) {
        let mut state = Zeroizing::new([[0u32; 1]; 8]);
        self.one_block(adrs, words(sk_seed), &mut state);
        output(&state, 0, out);
    }

    fn f(&self, adrs: Address, x: &mut [u8; N]) {
        let mut state = Zeroizing::new([[0u32; 1]; 8]);
        self.one_block(adrs, words(x), &mut state);
        output(&state, 0, x);
    }

    /// In category 1, where `L` is SHA-256 (64-byte blocks), one block
    /// from `midstate`; otherwise SHA-512 from `large`.
    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut out = [0u8; N];
        if L::BLOCK_LEN == 64 {
            let mut state = [[0u32; 1]; 8];
            self.one_block(adrs, words(left).chain(words(right)), &mut state);
            output(&state, 0, &mut out);
        } else {
            let mut state = self.large.clone();
            state.update(&adrs.to_compressed());
            state.update(left);
            state.update(right);
            let mut digest = L::ZEROED_OUTPUT;
            state.finalize_into(&mut digest);
            truncate_into(digest.as_ref(), &mut out);
        }
        out
    }

    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N] {
        let mut state = self.large.clone();
        state.update(&adrs.to_compressed());
        state.update(nodes.as_flattened());
        let mut digest = L::ZEROED_OUTPUT;
        state.finalize_into(&mut digest);
        let mut out = [0u8; N];
        truncate_into(digest.as_ref(), &mut out);
        out
    }

    #[inline(never)]
    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N] {
        let mut mac = Hmac::<L>::default();
        mac.set_key(sk_prf);
        mac.update(opt_rand);
        for piece in message {
            mac.update(piece);
        }
        let mut tag = Box::new(Zeroizing::new(L::ZEROED_OUTPUT));
        mac.finalize_into(&mut tag);
        let mut r = [0u8; N];
        truncate_into((**tag).as_ref(), &mut r);
        r
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]) {
        let mut state = L::default();
        state.update(r);
        state.update(pk_seed);
        state.update(pk_root);
        for piece in message {
            state.update(piece);
        }
        let mut inner = L::ZEROED_OUTPUT;
        state.finalize_into(&mut inner);
        // MGF1 (RFC 8017 appendix B.2.1) with seed R ‖ PK.seed ‖ inner.
        let mut block = L::ZEROED_OUTPUT;
        for (counter, chunk) in (0u32..).zip(out.chunks_mut(L::OUTPUT_LEN)) {
            state.update(r);
            state.update(pk_seed);
            state.update(inner.as_ref());
            state.update(&counter.to_be_bytes());
            state.finalize_into(&mut block);
            for (byte, value) in chunk.iter_mut().zip(block.as_ref()) {
                *byte = *value;
            }
        }
    }

    /// In category 1, where T_l is SHA-256 (64-byte blocks), four lists at
    /// a time, one per lane, each laid out whole and then compressed block
    /// by block; a group of fewer than four fills its spare lanes with its
    /// last list. The lists are public, the chain ends of WOTS+ public keys.
    fn ts(&self, adrs: impl Fn(usize) -> Address, nodes: &[[u8; N]], out: &mut [[u8; N]]) {
        /// The words of the longest input laid out here: T_len of the
        /// 35 nodes of a category 1 WOTS+ public key takes 10 blocks.
        const CAPACITY: usize = 12 * 16;
        let len = nodes.len().checked_div(out.len()).unwrap_or(0);
        let words_needed = (5 + len * N / 4 + 3).next_multiple_of(16);
        if L::BLOCK_LEN != 64 || out.len() < 2 || len == 0 || words_needed > CAPACITY {
            return each_t(self, adrs, nodes, out);
        }
        let mut laid_out = [[0u32; CAPACITY]; LANES];
        for (group, outs) in out.chunks_mut(LANES).enumerate() {
            for (lane, stream) in laid_out.iter_mut().enumerate() {
                let list = group * LANES + lane.min(outs.len() - 1);
                let nodes = nodes.iter().skip(list * len).take(len);
                lay_out(adrs(list), nodes.flat_map(words), |at, word| {
                    stream[at] = word
                });
            }
            let mut state = self.midstate.map(|word| [word; LANES]);
            let mut block = [[0u32; LANES]; 16];
            for start in (0..words_needed).step_by(16) {
                for (lane, stream) in laid_out.iter().enumerate() {
                    for (row, &word) in block.iter_mut().zip(&stream[start..start + 16]) {
                        row[lane] = word;
                    }
                }
                sha256::compress(&mut state, &mut block);
            }
            for (lane, node) in outs.iter_mut().enumerate() {
                output(&state, lane, node);
            }
        }
    }

    /// Four runs at a time, one per lane. Each step lays out every busy
    /// lane's next PRF or F block and compresses the four together; a lane
    /// whose run ends writes its value out and takes the next run, longest
    /// first, so that the lanes run out of work together. Run lengths are
    /// public, digits of a message the signature carries. Secret values
    /// stay in `state` and `block`, which are wiped on return.
    #[inline(never)]
    fn runs(&self, sk_seed: Option<&[u8; N]>, values: &mut [[u8; N]], run: impl Fn(usize) -> Run) {
        if values.len() < 2 {
            return one_by_one(self, sk_seed, values, run);
        }
        let mut order = [(0u32, 0u16); MAX_ORDERED];
        let ordered = values.len().min(MAX_ORDERED);
        let order = &mut order[..ordered];
        for (index, slot) in order.iter_mut().enumerate() {
            *slot = (u32::MAX - run(index).steps, index as u16);
        }
        if order.windows(2).any(|pair| pair[0].0 != pair[1].0) {
            sort_order(order);
        }
        let mut pending = order
            .iter()
            .map(|&(_, index)| usize::from(index))
            .chain(ordered..values.len());
        let mut state = Zeroizing::new([[0u32; LANES]; 8]);
        let mut block = Zeroizing::new([[0u32; LANES]; 16]);
        let mut lanes = [Lane::IDLE; LANES];
        loop {
            for lane in &mut lanes {
                while lane.input == Input::Idle {
                    let Some(value) = pending.next() else {
                        break;
                    };
                    *lane = Lane::start(value, run(value), sk_seed.is_some());
                }
            }
            if lanes.iter().all(|lane| lane.input == Input::Idle) {
                return;
            }
            for (at, lane) in lanes.iter().enumerate() {
                match lane.input {
                    Input::Idle => {}
                    Input::Prf(adrs) => {
                        if let Some(sk_seed) = sk_seed {
                            fill(&mut block, at, adrs, words(sk_seed));
                        }
                    }
                    Input::Given => fill(&mut block, at, lane.adrs, words(&values[lane.value])),
                    Input::Chained => {
                        let chained = state.iter().take(N / 4).map(|row| row[at]);
                        fill(&mut block, at, lane.adrs, chained);
                    }
                }
            }
            for (row, &word) in state.iter_mut().zip(&self.midstate) {
                *row = [word; LANES];
            }
            sha256::compress(&mut state, &mut block);
            for (at, lane) in lanes.iter_mut().enumerate() {
                if lane.advance() {
                    output(&state, at, &mut values[lane.value]);
                }
            }
        }
    }
}

/// A `D` state that has absorbed `PK.seed ‖ toByte(0, block − n)`, one full
/// block.
/// Sorts the lane order of [`Sha2::runs`] ascending, by insertion: its keys
/// are distinct, so any sort gives the same order, and there are at most
/// [`MAX_ORDERED`] of them, few enough. The keys are the chains' lengths,
/// which are public, but the standard library's sort moves them through
/// pointers it keeps in memory, which the constant-time scan
/// (`scripts/ct-scans/slh-dsa.scan`) counts as secret; this one moves them
/// by index, which the scan follows.
fn sort_order(order: &mut [(u32, u16)]) {
    for next in 1..order.len() {
        let entry = order[next];
        let mut at = next;
        while at > 0 && order[at - 1] > entry {
            order[at] = order[at - 1];
            at -= 1;
        }
        order[at] = entry;
    }
}

fn seeded<D: Digest, const N: usize>(pk_seed: &[u8; N]) -> D {
    const ZEROS: [u8; 128] = [0; 128];
    let mut state = D::default();
    state.update(pk_seed);
    state.update(&ZEROS[..D::BLOCK_LEN - N]);
    state
}

/// Trunc_n: the first `N` bytes of `digest`, into `out`.
fn truncate_into<const N: usize>(digest: &[u8], out: &mut [u8; N]) {
    for (byte, value) in out.iter_mut().zip(digest) {
        *byte = *value;
    }
}

/// The SHAKE256 instantiation (section 11.1).
pub(super) struct Shake<const N: usize> {
    pk_seed: [u8; N],
}

impl<const N: usize> Shake<N> {
    /// SHAKE256(PK.seed ‖ ADRS ‖ pieces, 8n).
    fn sponge(&self, adrs: Address, pieces: &[&[u8]]) -> [u8; N] {
        let mut state = Shake256::default();
        state.update(&self.pk_seed);
        state.update(&adrs.to_bytes());
        for piece in pieces {
            state.update(piece);
        }
        squeeze(&mut state)
    }

    /// SHAKE256(PK.seed ‖ ADRS ‖ nodes) for an input that fits in one
    /// block of the 136-byte rate, as the inputs of F, H and PRF do (at most
    /// 3n + 32 = 128 bytes), permuted in `state`, whose first n bytes are
    /// then the output ([`squeeze_lanes`]). The input, a whole number of
    /// 8-byte lanes since n is, goes straight into the zeroed state,
    /// followed by the SHAKE suffix and pad10*1 (FIPS 202 sections 5.1 and
    /// 6.2), and one permutation gives the output. This skips the general
    /// sponge's bookkeeping of a partial block; the byte-at-a-time sponge it
    /// was written against made F take about 1.4 times as long as the
    /// permutation alone.
    fn one_block<const PARTS: usize>(
        &self,
        adrs: Address,
        nodes: [&[u8; N]; PARTS],
        state: &mut [u64; 25],
    ) {
        const RATE: usize = 136;
        let used = const {
            let used = N * (1 + PARTS) + 32;
            assert!(
                N.is_multiple_of(8) && used < RATE,
                "the input must be whole lanes and leave room for the padding"
            );
            used / 8
        };
        let adrs = adrs.to_bytes();
        let input = self
            .pk_seed
            .as_chunks::<8>()
            .0
            .iter()
            .chain(adrs.as_chunks::<8>().0)
            .chain(nodes.iter().flat_map(|node| node.as_chunks::<8>().0));
        for (lane, word) in state.iter_mut().zip(input) {
            *lane = u64::from_le_bytes(*word);
        }
        state[used] ^= 0x1f;
        state[RATE / 8 - 1] ^= 0x80 << 56;
        keccak_f1600(state);
    }
}

/// The first `N` bytes of a Keccak state, the output of one squeeze, into
/// `out`.
fn squeeze_lanes<const N: usize>(state: &[u64; 25], out: &mut [u8; N]) {
    for (chunk, lane) in out.chunks_mut(8).zip(state) {
        for (byte, value) in chunk.iter_mut().zip(lane.to_le_bytes()) {
            *byte = value;
        }
    }
}

impl<const N: usize> Suite<N> for Shake<N> {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self { pk_seed: *pk_seed }
    }

    #[inline(never)]
    fn prf(&self, adrs: Address, sk_seed: &[u8; N], out: &mut [u8; N]) {
        let mut state = Zeroizing::new([0u64; 25]);
        self.one_block(adrs, [sk_seed], &mut state);
        squeeze_lanes(&state, out);
    }

    fn f(&self, adrs: Address, x: &mut [u8; N]) {
        let mut state = Zeroizing::new([0u64; 25]);
        self.one_block(adrs, [&*x], &mut state);
        squeeze_lanes(&state, x);
    }

    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut state = Zeroizing::new([0u64; 25]);
        self.one_block(adrs, [left, right], &mut state);
        let mut out = [0u8; N];
        squeeze_lanes(&state, &mut out);
        out
    }

    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N] {
        self.sponge(adrs, &[nodes.as_flattened()])
    }

    #[inline(never)]
    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N] {
        let mut state = Shake256::default();
        state.update(sk_prf);
        state.update(opt_rand);
        for piece in message {
            state.update(piece);
        }
        squeeze(&mut state)
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]) {
        let mut state = Shake256::default();
        state.update(r);
        state.update(pk_seed);
        state.update(pk_root);
        for piece in message {
            state.update(piece);
        }
        state.reader().read(out);
    }
}

/// The first `N` bytes of output of the message `state` has absorbed.
fn squeeze<const N: usize>(state: &mut Shake256) -> [u8; N] {
    let mut out = [0u8; N];
    state.reader().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_hash::{Digest, Sha256, Sha512};

    use super::{Run, Sha2, Shake, Suite, one_by_one};
    use crate::slh_dsa::address::{Address, Kind};

    /// A deterministic byte stream for test inputs.
    struct Bytes(u32);

    impl Bytes {
        fn next(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 17;
            self.0 ^= self.0 << 5;
            self.0
        }

        fn node<const N: usize>(&mut self) -> [u8; N] {
            core::array::from_fn(|_| self.next() as u8)
        }
    }

    /// SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRS_c ‖ pieces), truncated to
    /// n bytes, straight from FIPS 205 section 11.2 through the general
    /// SHA-256.
    fn sha256_reference<const N: usize>(
        pk_seed: &[u8; N],
        adrs: Address,
        pieces: &[&[u8]],
    ) -> [u8; N] {
        let mut state = Sha256::default();
        state.update(pk_seed);
        state.update(&[0; 64][N..]);
        state.update(&adrs.to_compressed());
        for piece in pieces {
            state.update(piece);
        }
        let mut digest = [0u8; 32];
        state.finalize_into(&mut digest);
        core::array::from_fn(|i| digest[i])
    }

    fn sample_address(bytes: &mut Bytes) -> Address {
        let mut adrs = Address::new(
            bytes.next() % 64,
            u64::from(bytes.next()) << 32 | u64::from(bytes.next()),
        )
        .with_kind(Kind::WotsHash);
        adrs.set_key_pair(bytes.next());
        adrs.set_chain(bytes.next());
        adrs.set_hash(bytes.next());
        adrs
    }

    /// PRF, F and (in category 1) H laid out as one block from the
    /// midstate match the specification's SHA-256 over the whole input.
    fn one_block_matches_sha256<L: Digest, const N: usize>() {
        let mut bytes = Bytes(0x5eed_0000 + N as u32);
        for _ in 0..20 {
            let pk_seed = bytes.node::<N>();
            let suite = <Sha2<L> as Suite<N>>::new(&pk_seed);
            let adrs = sample_address(&mut bytes);
            let (x, y) = (bytes.node::<N>(), bytes.node::<N>());
            let mut out = [0u8; N];
            suite.prf(adrs, &x, &mut out);
            assert_eq!(out, sha256_reference(&pk_seed, adrs, &[&x]), "PRF, n = {N}");
            let mut value = x;
            suite.f(adrs, &mut value);
            assert_eq!(value, sha256_reference(&pk_seed, adrs, &[&x]), "F, n = {N}");
            if L::BLOCK_LEN == 64 {
                assert_eq!(
                    suite.h(adrs, &x, &y),
                    sha256_reference(&pk_seed, adrs, &[&x, &y]),
                    "H, n = {N}"
                );
            }
        }
    }

    #[test]
    fn one_block_prf_f_and_h_match_sha256_over_the_whole_input() {
        one_block_matches_sha256::<Sha256, 16>();
        one_block_matches_sha256::<Sha512, 24>();
        one_block_matches_sha256::<Sha512, 32>();
    }

    /// Batches of runs of uneven lengths, some starting from PRF and some
    /// from the value given, give in four lanes what they give one at a
    /// time; a run of length zero leaves its value alone.
    fn lanes_match_one_by_one<L: Digest, const N: usize>() {
        let mut bytes = Bytes(0xba7c_0000 + N as u32);
        for count in 0..=11 {
            for with_secret in [false, true] {
                let pk_seed = bytes.node::<N>();
                let sk_seed = bytes.node::<N>();
                let suite = <Sha2<L> as Suite<N>>::new(&pk_seed);
                let base = sample_address(&mut bytes);
                let runs: Vec<Run> = (0..count)
                    .map(|i| {
                        let mut adrs = base;
                        adrs.set_chain(i);
                        let mut prf = adrs.with_kind_and_key_pair(Kind::WotsPrf);
                        prf.set_chain(i);
                        Run {
                            prf: (!bytes.next().is_multiple_of(3)).then_some(prf),
                            adrs,
                            first: bytes.next() % 8,
                            steps: bytes.next() % 9,
                        }
                    })
                    .collect();
                let start: Vec<[u8; N]> = (0..count).map(|_| bytes.node::<N>()).collect();
                let sk_seed = with_secret.then_some(&sk_seed);
                let mut lanes = start.clone();
                suite.runs(sk_seed, &mut lanes, |i| runs[i]);
                let mut alone = start.clone();
                one_by_one(&suite, sk_seed, &mut alone, |i| runs[i]);
                assert_eq!(lanes, alone, "n = {N}, {count} runs, secret {with_secret}");
            }
        }
    }

    /// T_l of groups of lists of WOTS+ lengths (35, 51, 67) and of other
    /// lengths, one to nine lists, in lanes and one list at a time.
    fn ts_match_each_t<L: Digest, const N: usize>() {
        let mut bytes = Bytes(0x7a11_0000 + N as u32);
        for len in [1, 2, 3, 2 * N + 3, 35] {
            for count in 0..=9 {
                let pk_seed = bytes.node::<N>();
                let suite = <Sha2<L> as Suite<N>>::new(&pk_seed);
                let base = sample_address(&mut bytes).with_kind(Kind::WotsPk);
                let adrs = |list: usize| {
                    let mut adrs = base;
                    adrs.set_key_pair(list as u32 * 7);
                    adrs
                };
                let nodes: Vec<[u8; N]> = (0..len * count).map(|_| bytes.node::<N>()).collect();
                let mut lanes = alloc::vec![[0u8; N]; count];
                suite.ts(adrs, &nodes, &mut lanes);
                let alone: Vec<[u8; N]> = nodes
                    .chunks_exact(len)
                    .enumerate()
                    .map(|(list, nodes)| suite.t(adrs(list), nodes))
                    .collect();
                assert_eq!(lanes, alone, "n = {N}, {count} lists of {len}");
            }
        }
    }

    #[test]
    fn ts_in_lanes_match_t_one_list_at_a_time() {
        ts_match_each_t::<Sha256, 16>();
        ts_match_each_t::<Sha512, 24>();
    }

    #[test]
    fn runs_in_lanes_match_runs_one_at_a_time() {
        lanes_match_one_by_one::<Sha256, 16>();
        lanes_match_one_by_one::<Sha512, 24>();
        lanes_match_one_by_one::<Sha512, 32>();
    }

    fn agree<const N: usize>() {
        let pk_seed: [u8; N] = core::array::from_fn(|i| i as u8);
        let left: [u8; N] = core::array::from_fn(|i| 0x80 | i as u8);
        let right: [u8; N] = core::array::from_fn(|i| 0x40 ^ i as u8);
        let shake = <Shake<N> as Suite<N>>::new(&pk_seed);
        let mut adrs = Address::new(3, 0x0102_0304_0506_0708).with_kind(Kind::Tree);
        adrs.set_tree_index(77);
        let mut x = left;
        shake.f(adrs, &mut x);
        assert_eq!(x, shake.sponge(adrs, &[&left]), "F, n = {N}");
        let mut x = left;
        shake.prf(adrs, &right, &mut x);
        assert_eq!(x, shake.sponge(adrs, &[&right]), "PRF, n = {N}");
        assert_eq!(
            shake.h(adrs, &left, &right),
            shake.sponge(adrs, &[&left, &right]),
            "H, n = {N}"
        );
    }

    #[test]
    fn one_block_shake_matches_the_sponge_for_every_n() {
        agree::<16>();
        agree::<24>();
        agree::<32>();
    }
}
