//! The TLS 1.2 PRF and what it derives (RFC 5246 §5, §6.3, §7.4.9, §8.1;
//! RFC 7627 §4; RFC 5705 §4): the master secret, the key block, Finished,
//! and exported keying material.
//!
//! The master secret and the key block each live in a zeroed heap
//! allocation, are written there in place by the PRF, and are wiped on
//! drop; the PRF's intermediate values are wiped as it goes.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_hash::tls1_prf;
use subtle::Choice;
use zeroize::Zeroize;

use crate::Error;
use crate::key_schedule::tags_match;
use crate::suite::{SuiteHash, with_suite_hash};
use crate::tls12::suite::Tls12CipherSuite;

/// The length of a master secret (RFC 5246 §8.1).
pub(crate) const MASTER_SECRET_LEN: usize = 48;

/// The length of Finished's `verify_data` in every suite here (RFC 5246
/// §7.4.9).
pub(crate) const VERIFY_DATA_LEN: usize = 12;

/// The longest key block: two SHA-384 MAC keys, two AES-256 keys, and two
/// 12-byte ChaCha20-Poly1305 IVs could never meet in one suite, so 2 × (48
/// + 32 + 16) bounds them all.
const MAX_KEY_BLOCK_LEN: usize = 2 * (48 + 32 + 16);

/// `PRF(secret, label, seed)` with `P_<hash>` (RFC 5246 §5), the seed
/// given in parts, writing `out.len()` bytes: OpenSSL's TLS1-PRF as
/// [`oxi_ssl_hash::tls1_prf`] computes it, over the label and the seed's
/// parts joined. The label and the seed are public; the secret is not, so
/// this is not inlined, and `scripts/ct-check.sh` scans it as a root with
/// the secret named (`scripts/ct-scans/tls-tls12.scan`).
///
/// # Errors
///
/// [`Error::InvalidLabel`] for an empty label and seed, which none of the
/// derivations here has.
#[inline(never)]
pub(crate) fn prf(
    hash: SuiteHash,
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut joined =
        Vec::with_capacity(label.len() + seed.iter().map(|part| part.len()).sum::<usize>());
    joined.extend_from_slice(label);
    for part in seed {
        joined.extend_from_slice(part);
    }
    with_suite_hash!(hash, D => tls1_prf::derive::<D>(secret, &joined, out))
        .map_err(|_| Error::InvalidLabel)
}

/// The master secret of one session (RFC 5246 §8.1, RFC 7627 §4).
pub(crate) struct MasterSecret {
    hash: SuiteHash,
    bytes: Box<[u8; MASTER_SECRET_LEN]>,
}

impl MasterSecret {
    /// `PRF(pre_master_secret, "master secret", client_random +
    /// server_random)`.
    pub(crate) fn derive(
        suite: Tls12CipherSuite,
        pre_master_secret: &[u8],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<Self, Error> {
        let mut secret = Self::zeroed(suite);
        prf(
            secret.hash,
            pre_master_secret,
            b"master secret",
            &[client_random, server_random],
            &mut secret.bytes[..],
        )?;
        Ok(secret)
    }

    /// The extended master secret, `PRF(pre_master_secret, "extended
    /// master secret", session_hash)` (RFC 7627 §4).
    pub(crate) fn derive_extended(
        suite: Tls12CipherSuite,
        pre_master_secret: &[u8],
        session_hash: &[u8],
    ) -> Result<Self, Error> {
        let mut secret = Self::zeroed(suite);
        prf(
            secret.hash,
            pre_master_secret,
            b"extended master secret",
            &[session_hash],
            &mut secret.bytes[..],
        )?;
        Ok(secret)
    }

    /// A master secret as a key log gave it, for tests that reseal a
    /// session's records.
    #[cfg(test)]
    pub(crate) fn from_bytes(suite: Tls12CipherSuite, bytes: &[u8]) -> Self {
        let mut secret = Self::zeroed(suite);
        secret.bytes.copy_from_slice(bytes);
        secret
    }

    /// A master secret from its bytes, as a ticket holds them: `None`
    /// unless `bytes` is 48 bytes long.
    pub(crate) fn from_slice(suite: Tls12CipherSuite, bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; MASTER_SECRET_LEN] = bytes.try_into().ok()?;
        let mut secret = Self::zeroed(suite);
        secret.bytes.copy_from_slice(bytes);
        Some(secret)
    }

    /// A copy in a new home of its own, for a session kept to be resumed.
    pub(crate) fn duplicate(&self) -> Self {
        let mut copy = Self {
            hash: self.hash,
            bytes: Box::new([0; MASTER_SECRET_LEN]),
        };
        copy.bytes.copy_from_slice(&self.bytes[..]);
        copy
    }

    fn zeroed(suite: Tls12CipherSuite) -> Self {
        Self {
            hash: suite.prf_hash(),
            bytes: Box::new([0; MASTER_SECRET_LEN]),
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..]
    }

    /// The key block (RFC 5246 §6.3): `PRF(master_secret, "key
    /// expansion", server_random + client_random)`, as long as `suite`
    /// needs. It is not inlined, so `scripts/ct-check.sh` scans it as a
    /// root (`scripts/ct-scans/tls-tls12.scan`).
    #[inline(never)]
    pub(crate) fn key_block(
        &self,
        suite: Tls12CipherSuite,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<KeyBlock, Error> {
        let lengths = suite.record_cipher().key_block_lengths();
        let (mac, key, iv) = lengths;
        let len = 2 * (mac + key + iv);
        let mut block = KeyBlock {
            bytes: Box::new([0; MAX_KEY_BLOCK_LEN]),
            lengths,
        };
        prf(
            self.hash,
            self.as_bytes(),
            b"key expansion",
            &[server_random, client_random],
            &mut block.bytes[..len],
        )?;
        Ok(block)
    }

    /// Finished's `verify_data` over `transcript_hash`, the hash of every
    /// handshake message so far (RFC 5246 §7.4.9).
    pub(crate) fn verify_data(
        &self,
        label: FinishedLabel,
        transcript_hash: &[u8],
    ) -> Result<[u8; VERIFY_DATA_LEN], Error> {
        let mut out = [0u8; VERIFY_DATA_LEN];
        prf(
            self.hash,
            self.as_bytes(),
            label.as_bytes(),
            &[transcript_hash],
            &mut out,
        )?;
        Ok(out)
    }

    /// Checks a received Finished body against the one computed, in
    /// constant time.
    ///
    /// # Errors
    ///
    /// [`Error::BadFinished`] when it does not match, its length included.
    pub(crate) fn check_finished(
        &self,
        label: FinishedLabel,
        transcript_hash: &[u8],
        received: &[u8],
    ) -> Result<(), Error> {
        let mut expected = self.verify_data(label, transcript_hash)?;
        let matched: Choice = tags_match(&expected, received);
        expected.zeroize();
        if bool::from(matched) {
            Ok(())
        } else {
            Err(Error::BadFinished)
        }
    }

    /// Keying material for `label` and `context` (RFC 5705 §4):
    /// `PRF(master_secret, label, client_random + server_random +
    /// context_length + context)`, or without the last two when there is
    /// no context, which RFC 5705 §4 keeps apart from an empty one.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] for a context over 65,535 bytes or a label
    /// RFC 5705 §4 reserves.
    pub(crate) fn export(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let reserved = [
            &b"client finished"[..],
            b"server finished",
            b"master secret",
            b"key expansion",
            b"extended master secret",
        ];
        if reserved.contains(&label) {
            return Err(Error::InvalidLabel);
        }
        let mut seed: Vec<&[u8]> = alloc::vec![client_random, server_random];
        let len;
        if let Some(context) = context {
            len = u16::try_from(context.len())
                .map_err(|_| Error::InvalidLabel)?
                .to_be_bytes();
            seed.push(&len);
            seed.push(context);
        }
        prf(self.hash, self.as_bytes(), label, &seed, out)
    }
}

impl Drop for MasterSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl core::fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MasterSecret").finish_non_exhaustive()
    }
}

/// The label of a Finished message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FinishedLabel {
    Client,
    Server,
}

impl FinishedLabel {
    const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Client => b"client finished",
            Self::Server => b"server finished",
        }
    }
}

/// The key block: each side's MAC key, encryption key, and implicit IV, in
/// that order, the client's first of each (RFC 5246 §6.3).
pub(crate) struct KeyBlock {
    bytes: Box<[u8; MAX_KEY_BLOCK_LEN]>,
    lengths: (usize, usize, usize),
}

/// One direction's keys out of a [`KeyBlock`].
#[derive(Clone, Copy)]
pub(crate) struct DirectionKeys<'a> {
    pub(crate) mac_key: &'a [u8],
    pub(crate) key: &'a [u8],
    pub(crate) iv: &'a [u8],
}

impl KeyBlock {
    /// The keys of the side that writes as the client (`client`) or the
    /// server.
    pub(crate) fn direction(&self, client: bool) -> DirectionKeys<'_> {
        let (mac, key, iv) = self.lengths;
        let pick = |at: usize, len: usize| {
            let start = at + if client { 0 } else { len };
            &self.bytes[start..start + len]
        };
        DirectionKeys {
            mac_key: pick(0, mac),
            key: pick(2 * mac, key),
            iv: pick(2 * (mac + key), iv),
        }
    }
}

impl Drop for KeyBlock {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{FinishedLabel, MasterSecret, prf};
    use crate::Error;
    use crate::suite::SuiteHash;
    use crate::tls12::suite::Tls12CipherSuite;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The TLS 1.2 PRF test vector for P_SHA256 circulated on the IETF TLS
    /// list (Mavrogiannopoulos, 2009), as `openssl kdf -kdfopt
    /// digest:SHA256 -kdfopt hexsecret:... -kdfopt seed:... TLS1-PRF`
    /// reproduces it: 100 bytes.
    #[test]
    fn p_sha256_matches_the_published_vector() {
        let secret = hex("9b be 43 6b a9 40 f0 17 b1 76 52 84 9a 71 db 35");
        let seed = hex("a0 ba 9f 93 6c da 31 18 27 a6 f7 96 ff d5 19 8c");
        let mut out = [0u8; 100];
        prf(
            SuiteHash::Sha256,
            &secret,
            b"test label",
            &[&seed],
            &mut out,
        )
        .expect("derives");
        let expected = hex(
            "e3 f2 29 ba 72 7b e1 7b 8d 12 26 20 55 7c d4 53 c2 aa b2 1d 07 c3 d4 95 32 9b 52 d4 \
             e6 1e db 5a 6b 30 17 91 e9 0d 35 c9 c9 a4 6b 4e 14 ba f9 af 0f a0 22 f7 07 7d ef 17 \
             ab fd 37 97 c0 56 4b ab 4f bc 91 66 6e 9d ef 9b 97 fc e3 4f 79 67 89 ba a4 80 82 d1 \
             22 ee 42 c5 a7 2e 5a 51 10 ff f7 01 87 34 7b 66",
        );
        assert_eq!(out[..], expected[..]);
    }

    /// The same list's P_SHA384 vector, 148 bytes.
    #[test]
    fn p_sha384_matches_the_published_vector() {
        let secret = hex("b8 0b 73 3d 6c ee fc dc 71 56 6e a4 8e 55 67 df");
        let seed = hex("cd 66 5c f6 a8 44 7d d6 ff 8b 27 55 5e db 74 65");
        let mut out = [0u8; 148];
        prf(
            SuiteHash::Sha384,
            &secret,
            b"test label",
            &[&seed],
            &mut out,
        )
        .expect("derives");
        let expected = hex(
            "7b 0c 18 e9 ce d4 10 ed 18 04 f2 cf a3 4a 33 6a 1c 14 df fb 49 00 bb 5f d7 94 21 07 \
             e8 1c 83 cd e9 ca 0f aa 60 be 9f e3 4f 82 b1 23 3c 91 46 a0 e5 34 cb 40 0f ed 27 00 \
             88 4f 9d c2 36 f8 0e dd 8b fa 96 11 44 c9 e8 d7 92 ec a7 22 a7 b3 2f c3 d4 16 d4 73 \
             eb c2 c5 fd 4a bf da d0 5d 91 84 25 9b 5b f8 cd 4d 90 fa 0d 31 e2 de c4 79 e4 f1 a2 \
             60 66 f2 ee a9 a6 92 36 a3 e5 26 55 c9 e9 ae e6 91 c8 f3 a2 68 54 30 8d 5e aa 3b e8 \
             5e 09 90 70 3d 73 e5 6f",
        );
        assert_eq!(out[..], expected[..]);
    }

    #[test]
    fn the_seed_may_come_in_parts() {
        let mut whole = [0u8; 70];
        let mut parts = [0u8; 70];
        prf(
            SuiteHash::Sha256,
            b"key",
            b"label",
            &[b"abcdef"],
            &mut whole,
        )
        .expect("derives");
        prf(
            SuiteHash::Sha256,
            b"key",
            b"label",
            &[b"ab", b"", b"cdef"],
            &mut parts,
        )
        .expect("derives");
        assert_eq!(whole, parts);
    }

    #[test]
    fn the_key_block_splits_client_then_server_for_each_field() {
        let suite = Tls12CipherSuite::EcdheRsaAes128CbcSha;
        let master = MasterSecret::derive(suite, &[1; 32], &[2; 32], &[3; 32]).expect("derives");
        let block = master
            .key_block(suite, &[2; 32], &[3; 32])
            .expect("derives");
        let mut raw = [0u8; 2 * (20 + 16)];
        prf(
            SuiteHash::Sha256,
            master.as_bytes(),
            b"key expansion",
            &[&[3; 32], &[2; 32]],
            &mut raw,
        )
        .expect("derives");
        let client = block.direction(true);
        let server = block.direction(false);
        assert_eq!(client.mac_key, &raw[..20]);
        assert_eq!(server.mac_key, &raw[20..40]);
        assert_eq!(client.key, &raw[40..56]);
        assert_eq!(server.key, &raw[56..72]);
        assert!(client.iv.is_empty() && server.iv.is_empty());
    }

    #[test]
    fn extended_and_standard_master_secrets_differ_and_finished_checks() {
        let suite = Tls12CipherSuite::EcdheEcdsaAes256GcmSha384;
        let standard = MasterSecret::derive(suite, &[9; 48], &[1; 32], &[2; 32]).expect("derives");
        let extended = MasterSecret::derive_extended(suite, &[9; 48], &[7; 48]).expect("derives");
        assert_ne!(standard.as_bytes(), extended.as_bytes());
        let data = extended
            .verify_data(FinishedLabel::Client, &[5; 48])
            .expect("derives");
        assert_eq!(
            extended.check_finished(FinishedLabel::Client, &[5; 48], &data),
            Ok(())
        );
        assert_eq!(
            extended.check_finished(FinishedLabel::Server, &[5; 48], &data),
            Err(Error::BadFinished)
        );
        assert_eq!(
            extended.check_finished(FinishedLabel::Client, &[5; 48], &data[..11]),
            Err(Error::BadFinished)
        );
    }

    #[test]
    fn export_refuses_reserved_labels() {
        let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
        let master = MasterSecret::derive(suite, &[9; 32], &[1; 32], &[2; 32]).expect("derives");
        let mut out = [0u8; 16];
        assert_eq!(
            master.export(b"key expansion", Some(&[]), &[1; 32], &[2; 32], &mut out),
            Err(Error::InvalidLabel)
        );
        assert_eq!(
            master.export(b"EXPORTER-test", Some(&[]), &[1; 32], &[2; 32], &mut out),
            Ok(())
        );
    }

    /// RFC 5705 §4: with a context, the seed carries its two-byte length
    /// and the context after the randoms; with none, the randoms alone,
    /// as OpenSSL's `s_client -keymatexport` derives it.
    #[test]
    fn export_seeds_a_context_with_its_length_and_no_context_without() {
        let suite = Tls12CipherSuite::EcdheEcdsaAes128GcmSha256;
        let master = MasterSecret::derive(suite, &[9; 32], &[1; 32], &[2; 32]).expect("derives");
        let expected = |seed: &[&[u8]]| {
            let mut out = [0u8; 24];
            prf(
                master.hash,
                master.as_bytes(),
                b"EXPORTER-x",
                seed,
                &mut out,
            )
            .expect("derives");
            out
        };
        let export = |context: Option<&[u8]>| {
            let mut out = [0u8; 24];
            master
                .export(b"EXPORTER-x", context, &[1; 32], &[2; 32], &mut out)
                .expect("exports");
            out
        };
        assert_eq!(export(None), expected(&[&[1; 32], &[2; 32]]));
        assert_eq!(export(Some(&[])), expected(&[&[1; 32], &[2; 32], &[0, 0]]));
        assert_eq!(
            export(Some(b"ctx")),
            expected(&[&[1; 32], &[2; 32], &[0, 3], b"ctx"])
        );
        assert_ne!(export(None), export(Some(&[])));
    }
}
