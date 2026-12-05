//! The ciphers `enc` runs, the names the oracle takes for them, and the
//! streaming engines that run them.
//!
//! Every engine takes input in pieces of any length and appends output as
//! the oracle writes it: a block cipher every whole block as soon as it is
//! known, holding back the last whole block of a padded decryption until
//! [`Engine::finish`] checks its padding, and a stream cipher every byte at
//! once. Nothing an engine holds outlives it unwiped: the AES key schedule,
//! the CBC chaining and pending blocks, the CTR keystream, and the ChaCha20
//! key and keystream live in the library's zeroizing homes, and the ECB
//! pending block and the copy of the ChaCha20 key the stream keeps for its
//! next nonce in zeroizing boxes here.

use oxi_ssl::symm::{Aes, BLOCK_SIZE, CbcDecryptor, CbcEncryptor, ChaCha20, Ctr, Padding};
use zeroize::{Zeroize, Zeroizing};

/// How a cipher runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// AES in CBC mode, padded unless `-nopad`.
    Cbc,
    /// AES in ECB mode, padded unless `-nopad`; it takes no IV.
    Ecb,
    /// AES in CTR mode over the whole 16-byte IV.
    Ctr,
    /// ChaCha20 with a 16-byte IV: a 4-byte little-endian block counter,
    /// then the 12-byte nonce.
    ChaCha20,
}

/// A cipher `enc` runs.
#[derive(Debug, PartialEq, Eq)]
pub struct Cipher {
    /// The name the oracle prints, in its prompt: `AES-128-CBC`.
    pub name: &'static str,
    /// The names, aliases, and object identifier the oracle takes for it,
    /// in any case.
    pub names: &'static [&'static str],
    /// The key length in bytes.
    pub key_len: usize,
    /// The IV length in bytes; 0 for ECB.
    pub iv_len: usize,
    /// How it runs.
    pub mode: Mode,
}

/// The names `enc -list` prints for the ciphers oxi-ssl runs, in the
/// oracle's order.
pub const LISTED: &[&str] = &[
    "aes-128-cbc",
    "aes-128-ctr",
    "aes-128-ecb",
    "aes-192-cbc",
    "aes-192-ctr",
    "aes-192-ecb",
    "aes-256-cbc",
    "aes-256-ctr",
    "aes-256-ecb",
    "aes128",
    "aes192",
    "aes256",
    "chacha20",
];

/// Every cipher `enc` runs.
pub const CIPHERS: &[Cipher] = &[
    aes(
        "AES-128-CBC",
        &["AES-128-CBC", "AES128", "2.16.840.1.101.3.4.1.2"],
        16,
        Mode::Cbc,
    ),
    aes(
        "AES-192-CBC",
        &["AES-192-CBC", "AES192", "2.16.840.1.101.3.4.1.22"],
        24,
        Mode::Cbc,
    ),
    aes(
        "AES-256-CBC",
        &["AES-256-CBC", "AES256", "2.16.840.1.101.3.4.1.42"],
        32,
        Mode::Cbc,
    ),
    aes(
        "AES-128-ECB",
        &["AES-128-ECB", "2.16.840.1.101.3.4.1.1"],
        16,
        Mode::Ecb,
    ),
    aes(
        "AES-192-ECB",
        &["AES-192-ECB", "2.16.840.1.101.3.4.1.21"],
        24,
        Mode::Ecb,
    ),
    aes(
        "AES-256-ECB",
        &["AES-256-ECB", "2.16.840.1.101.3.4.1.41"],
        32,
        Mode::Ecb,
    ),
    aes("AES-128-CTR", &["AES-128-CTR"], 16, Mode::Ctr),
    aes("AES-192-CTR", &["AES-192-CTR"], 24, Mode::Ctr),
    aes("AES-256-CTR", &["AES-256-CTR"], 32, Mode::Ctr),
    Cipher {
        name: "ChaCha20",
        names: &["ChaCha20"],
        key_len: 32,
        iv_len: 16,
        mode: Mode::ChaCha20,
    },
];

const fn aes(
    name: &'static str,
    names: &'static [&'static str],
    key_len: usize,
    mode: Mode,
) -> Cipher {
    Cipher {
        name,
        names,
        key_len,
        iv_len: if matches!(mode, Mode::Ecb) { 0 } else { 16 },
        mode,
    }
}

/// The authenticated ciphers the oracle knows and `enc` refuses with
/// `AEAD ciphers not supported`, by every name it takes for them.
const AEAD: &[&str] = &[
    "1.2.156.10197.1.104.8",
    "1.2.156.10197.1.104.9",
    "1.2.410.200046.1.1.34",
    "1.2.410.200046.1.1.35",
    "1.2.410.200046.1.1.36",
    "1.2.410.200046.1.1.37",
    "1.2.410.200046.1.1.38",
    "1.2.410.200046.1.1.39",
    "2.16.840.1.101.3.4.1.26",
    "2.16.840.1.101.3.4.1.27",
    "2.16.840.1.101.3.4.1.46",
    "2.16.840.1.101.3.4.1.47",
    "2.16.840.1.101.3.4.1.6",
    "2.16.840.1.101.3.4.1.7",
    "AES-128-CBC-HMAC-SHA1",
    "AES-128-CBC-HMAC-SHA256",
    "AES-128-CCM",
    "AES-128-GCM",
    "AES-128-GCM-SIV",
    "AES-128-OCB",
    "AES-128-SIV",
    "AES-192-CCM",
    "AES-192-GCM",
    "AES-192-GCM-SIV",
    "AES-192-OCB",
    "AES-192-SIV",
    "AES-256-CBC-HMAC-SHA1",
    "AES-256-CBC-HMAC-SHA256",
    "AES-256-CCM",
    "AES-256-GCM",
    "AES-256-GCM-SIV",
    "AES-256-OCB",
    "AES-256-SIV",
    "ARIA-128-CCM",
    "ARIA-128-GCM",
    "ARIA-192-CCM",
    "ARIA-192-GCM",
    "ARIA-256-CCM",
    "ARIA-256-GCM",
    "ChaCha20-Poly1305",
    "id-aes128-CCM",
    "id-aes128-GCM",
    "id-aes192-CCM",
    "id-aes192-GCM",
    "id-aes256-CCM",
    "id-aes256-GCM",
    "SM4-CCM",
    "SM4-GCM",
];

/// The XTS ciphers the oracle knows and `enc` refuses with `XTS ciphers
/// not supported`.
const XTS: &[&str] = &[
    "1.2.156.10197.1.104.10",
    "1.3.111.2.1619.0.1.1",
    "1.3.111.2.1619.0.1.2",
    "AES-128-XTS",
    "AES-256-XTS",
    "SM4-XTS",
];

/// What a cipher option names.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// A cipher `enc` runs.
    Cipher(&'static Cipher),
    /// An authenticated cipher, which the oracle refuses by kind.
    Aead,
    /// An XTS cipher, which the oracle refuses by kind.
    Xts,
    /// No cipher oxi-ssl knows: one the oracle does not know either, or
    /// one it runs that oxi-ssl does not implement.
    Unknown,
}

impl Lookup {
    /// The cipher `name` names, in any case.
    pub fn find(name: &[u8]) -> Self {
        let is = |known: &str| known.as_bytes().eq_ignore_ascii_case(name);
        if let Some(cipher) = CIPHERS
            .iter()
            .find(|cipher| cipher.names.iter().any(|known| is(known)))
        {
            return Self::Cipher(cipher);
        }
        if AEAD.iter().any(|known| is(known)) {
            return Self::Aead;
        }
        if XTS.iter().any(|known| is(known)) {
            return Self::Xts;
        }
        Self::Unknown
    }
}

/// Why the last block failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadFinal;

/// A cipher running in one direction.
pub enum Engine {
    /// CBC encryption.
    CbcEncrypt(CbcEncryptor<Aes>),
    /// CBC decryption.
    CbcDecrypt(CbcDecryptor<Aes>),
    /// ECB encryption.
    EcbEncrypt(Ecb),
    /// ECB decryption.
    EcbDecrypt(Ecb),
    /// CTR, either way.
    Ctr(Ctr<Aes>),
    /// ChaCha20, either way.
    ChaCha20(ChaChaStream),
}

impl Engine {
    /// `cipher` keyed with `key` and `iv`, which are the cipher's lengths,
    /// encrypting or decrypting, with PKCS#7 padding unless `nopad`.
    /// `None` only for a key length AES does not take, which no cipher in
    /// the table has.
    pub fn new(cipher: &Cipher, key: &[u8], iv: &[u8], encrypt: bool, nopad: bool) -> Option<Self> {
        let padding = if nopad { Padding::None } else { Padding::Pkcs7 };
        let block = |iv: &[u8]| {
            let mut block = [0u8; BLOCK_SIZE];
            block.copy_from_slice(iv.get(..BLOCK_SIZE).unwrap_or(&[0; BLOCK_SIZE]));
            block
        };
        if cipher.mode == Mode::ChaCha20 {
            return Some(Self::ChaCha20(ChaChaStream::new(key, iv)));
        }
        let aes = Aes::new(key).ok()?;
        Some(match (cipher.mode, encrypt) {
            (Mode::Cbc, true) => Self::CbcEncrypt(CbcEncryptor::new(aes, &block(iv), padding)),
            (Mode::Cbc, false) => Self::CbcDecrypt(CbcDecryptor::new(aes, &block(iv), padding)),
            (Mode::Ecb, true) => Self::EcbEncrypt(Ecb::new(aes, padding)),
            (Mode::Ecb, false) => Self::EcbDecrypt(Ecb::new(aes, padding)),
            (Mode::Ctr | Mode::ChaCha20, _) => Self::Ctr(Ctr::new(aes, &block(iv))),
        })
    }

    /// Runs `input` through the cipher, appending what it gives to `out`:
    /// at most `input.len()` bytes and two blocks more.
    pub fn update(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        match self {
            Self::CbcEncrypt(cbc) => cbc.update(input, out),
            Self::CbcDecrypt(cbc) => cbc.update(input, out),
            Self::EcbEncrypt(ecb) => ecb.encrypt(input, out),
            Self::EcbDecrypt(ecb) => ecb.decrypt(input, out),
            Self::Ctr(ctr) => {
                let start = out.len();
                out.extend_from_slice(input);
                ctr.apply_keystream(out.get_mut(start..).unwrap_or_default());
            }
            Self::ChaCha20(chacha) => {
                let start = out.len();
                out.extend_from_slice(input);
                chacha.apply(out.get_mut(start..).unwrap_or_default());
            }
        }
    }

    /// Pads and encrypts, or checks and strips the padding of, the last
    /// block, appending at most one block to `out`.
    ///
    /// # Errors
    ///
    /// [`BadFinal`] when unpadded input is not a whole number of blocks, or
    /// a padded ciphertext does not end in valid padding.
    pub fn finish(self, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        match self {
            Self::CbcEncrypt(cbc) => cbc.finish(out).map_err(|_| BadFinal),
            Self::CbcDecrypt(cbc) => cbc.finish(out).map_err(|_| BadFinal),
            Self::EcbEncrypt(ecb) => ecb.finish_encrypt(out),
            Self::EcbDecrypt(ecb) => ecb.finish_decrypt(out),
            Self::Ctr(_) | Self::ChaCha20(_) => Ok(()),
        }
    }
}

/// AES in ECB mode, fed in pieces of any length.
///
/// The bytes waiting for a whole block live in a zeroizing box, and every
/// block on its way through in a zeroizing value. A padded decryption holds
/// back the last whole ciphertext block, which is public, and checks its
/// padding by decrypting it as a one-block CBC message under a zero IV,
/// which is its ECB decryption, so the check is the library's constant-time
/// one.
pub struct Ecb {
    aes: Aes,
    padding: Padding,
    pending: Box<Zeroizing<[u8; BLOCK_SIZE]>>,
    pending_len: usize,
    /// The last whole ciphertext block of a padded decryption.
    held: Option<[u8; BLOCK_SIZE]>,
}

impl Ecb {
    fn new(aes: Aes, padding: Padding) -> Self {
        Self {
            aes,
            padding,
            pending: Box::new(Zeroizing::new([0; BLOCK_SIZE])),
            pending_len: 0,
            held: None,
        }
    }

    /// Passes each whole block `input` completes after the pending bytes to
    /// `each`, in order, in a zeroizing scratch block; the bytes after the
    /// last whole block stay pending.
    fn whole_blocks(
        &mut self,
        mut input: &[u8],
        mut each: impl FnMut(&Aes, &mut [u8; BLOCK_SIZE]),
    ) {
        let mut block = Zeroizing::new([0u8; BLOCK_SIZE]);
        while !input.is_empty() {
            let take = (BLOCK_SIZE - self.pending_len).min(input.len());
            let (head, rest) = input.split_at(take);
            self.pending
                .get_mut(self.pending_len..self.pending_len + take)
                .unwrap_or_default()
                .copy_from_slice(head);
            self.pending_len += take;
            input = rest;
            if self.pending_len == BLOCK_SIZE {
                block.copy_from_slice(&self.pending[..]);
                self.pending.zeroize();
                self.pending_len = 0;
                each(&self.aes, &mut block);
            }
        }
    }

    fn encrypt(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        self.whole_blocks(input, |aes, block| {
            aes.encrypt_block(block);
            out.extend_from_slice(&block[..]);
        });
    }

    fn decrypt(&mut self, input: &[u8], out: &mut Zeroizing<Vec<u8>>) {
        let padded = self.padding == Padding::Pkcs7;
        let mut held = self.held.take();
        self.whole_blocks(input, |aes, block| {
            if padded {
                // Ciphertext is public, so the held copy needs no wiping.
                match held.replace(*block) {
                    Some(previous) => *block = previous,
                    None => return,
                }
            }
            aes.decrypt_block(block);
            out.extend_from_slice(&block[..]);
        });
        self.held = held;
    }

    fn finish_encrypt(mut self, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        match self.padding {
            Padding::None if self.pending_len == 0 => Ok(()),
            Padding::None => Err(BadFinal),
            Padding::Pkcs7 => {
                let pad = BLOCK_SIZE - self.pending_len;
                let filler = [pad as u8; BLOCK_SIZE];
                self.encrypt(filler.get(..pad).unwrap_or_default(), out);
                Ok(())
            }
        }
    }

    fn finish_decrypt(self, out: &mut Zeroizing<Vec<u8>>) -> Result<(), BadFinal> {
        if self.pending_len != 0 {
            return Err(BadFinal);
        }
        if self.padding == Padding::None {
            return Ok(());
        }
        let Some(held) = self.held else {
            return Err(BadFinal);
        };
        let mut last = CbcDecryptor::new(&self.aes, &[0; BLOCK_SIZE], Padding::Pkcs7);
        last.update(&held, out);
        last.finish(out).map_err(|_| BadFinal)
    }
}

/// ChaCha20 as the oracle runs it with a 16-byte IV: the first 8 bytes are
/// a 64-bit little-endian block counter whose low half is RFC 8439's
/// counter and whose high half is the first word of its nonce, so the
/// counter carries into that word rather than stopping at block 2^32; the
/// last 8 bytes are the rest of the nonce.
pub struct ChaChaStream {
    /// The key, in a heap home of its own so that moving the stream copies
    /// only a pointer.
    key: Box<Zeroizing<[u8; 32]>>,
    /// The high half of the block counter of `inner`.
    high: u32,
    nonce_tail: [u8; 8],
    inner: ChaCha20,
}

impl ChaChaStream {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        let mut own = Box::new(Zeroizing::new([0u8; 32]));
        own.copy_from_slice(key.get(..32).unwrap_or(&[0; 32]));
        let word = |at: usize| {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(iv.get(at..at + 4).unwrap_or(&[0; 4]));
            u32::from_le_bytes(bytes)
        };
        let (low, high) = (word(0), word(4));
        let mut nonce_tail = [0u8; 8];
        nonce_tail.copy_from_slice(iv.get(8..16).unwrap_or(&[0; 8]));
        let inner = ChaCha20::new(&own, &nonce(high, &nonce_tail), low);
        Self {
            key: own,
            high,
            nonce_tail,
            inner,
        }
    }

    fn apply(&mut self, mut data: &mut [u8]) {
        while !data.is_empty() {
            let left = usize::try_from(self.inner.remaining()).unwrap_or(usize::MAX);
            if left == 0 {
                self.high = self.high.wrapping_add(1);
                self.inner = ChaCha20::new(&self.key, &nonce(self.high, &self.nonce_tail), 0);
                continue;
            }
            let (now, rest) = data.split_at_mut(left.min(data.len()));
            // `now` is within what `remaining` allows, so this cannot fail.
            let _ = self.inner.apply_keystream(now);
            data = rest;
        }
    }
}

fn nonce(high: u32, tail: &[u8; 8]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&high.to_le_bytes());
    nonce[4..].copy_from_slice(tail);
    nonce
}

#[cfg(test)]
mod tests {
    use super::{CIPHERS, Lookup, Mode};

    #[test]
    fn names_ignore_case_and_take_aliases_and_oids() {
        let name = |text: &str| match Lookup::find(text.as_bytes()) {
            Lookup::Cipher(cipher) => cipher.name,
            Lookup::Aead => "AEAD",
            Lookup::Xts => "XTS",
            Lookup::Unknown => "unknown",
        };
        assert_eq!(name("aes128"), "AES-128-CBC");
        assert_eq!(name("Aes-256-Ctr"), "AES-256-CTR");
        assert_eq!(name("2.16.840.1.101.3.4.1.41"), "AES-256-ECB");
        assert_eq!(name("CHACHA20"), "ChaCha20");
        assert_eq!(name("aes-128-gcm"), "AEAD");
        assert_eq!(name("chacha20-poly1305"), "AEAD");
        assert_eq!(name("aes-128-xts"), "XTS");
        assert_eq!(name("aes-128-cfb"), "unknown");
        assert_eq!(name("id-aes128-CBC"), "unknown");
    }

    #[test]
    fn only_ecb_runs_without_an_iv() {
        for cipher in CIPHERS {
            assert_eq!(
                cipher.iv_len == 0,
                cipher.mode == Mode::Ecb,
                "{}",
                cipher.name
            );
        }
    }
}
