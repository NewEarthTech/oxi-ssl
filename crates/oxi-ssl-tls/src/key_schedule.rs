//! The TLS 1.3 key schedule (RFC 9846 §7), as type states.
//!
//! [`EarlySecret`] becomes [`HandshakeSecret`] and then [`MainSecret`],
//! each step consuming the one before, so a secret can only be derived in
//! the order of the schedule. Each stage derives exactly the secrets §7.1
//! lists for it. RFC 9846 renamed the "master" secrets of RFC 8446 to
//! "main" secrets and kept the labels: the main secret is RFC 8446's master
//! secret, [`MainSecret::exporter_secret`] its `exporter_master_secret`,
//! and [`MainSecret::resumption_secret`] its `resumption_master_secret`.
//!
//! Every secret lives in a zeroed heap allocation exactly as long as its
//! hash's output, is written there in place by HKDF, and is wiped when it
//! is dropped. Moving a secret moves a pointer. Secrets are never `Copy`
//! or `Clone`.

use alloc::boxed::Box;
use core::fmt;

use oxi_ssl_hash::{Algorithm, Digest, Hmac, hkdf};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::suite::{IV_LEN, MAX_HASH_LEN, SuiteHash, with_suite_hash};
use crate::{AeadAlgorithm, CipherSuite, Error, TranscriptHash};

const LABEL_PREFIX: &[u8] = b"tls13 ";
/// HkdfLabel.label is `opaque label<7..255>` and starts with "tls13 ".
const MAX_LABEL_LEN: usize = 255 - LABEL_PREFIX.len();
/// HkdfLabel.context is `opaque context<0..255>`.
const MAX_CONTEXT_LEN: usize = 255;
const MAX_INFO_LEN: usize = 2 + 1 + LABEL_PREFIX.len() + MAX_LABEL_LEN + 1 + MAX_CONTEXT_LEN;

/// The encoded HkdfLabel structure of §7.1, the `info` of HKDF-Expand.
struct HkdfLabel {
    bytes: [u8; MAX_INFO_LEN],
    len: usize,
}

impl HkdfLabel {
    fn new(length: usize, label: &[u8], context: &[u8]) -> Result<Self, Error> {
        if label.is_empty() || label.len() > MAX_LABEL_LEN || context.len() > MAX_CONTEXT_LEN {
            return Err(Error::InvalidLabel);
        }
        let length = u16::try_from(length).map_err(|_| Error::OutputTooLong)?;
        let mut info = Self {
            bytes: [0; MAX_INFO_LEN],
            len: 0,
        };
        // Both lengths were checked to fit a byte above.
        let label_len = (LABEL_PREFIX.len() + label.len()) as u8;
        let context_len = context.len() as u8;
        for part in [
            &length.to_be_bytes()[..],
            &[label_len],
            LABEL_PREFIX,
            label,
            &[context_len],
            context,
        ] {
            info.bytes[info.len..info.len + part.len()].copy_from_slice(part);
            info.len += part.len();
        }
        Ok(info)
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// HKDF-Expand-Label (§7.1): fills `out` with
/// `HKDF-Expand(secret, HkdfLabel(out.len(), "tls13 " + label, context))`.
///
/// The key schedule below uses it for every derivation; it is public for
/// protocols that derive their own keys from TLS secrets, such as QUIC's
/// "quic key" and "quic iv".
///
/// # Errors
///
/// [`Error::InvalidLabel`] for an empty label, a label over 249 bytes, or a
/// context over 255 bytes; [`Error::OutputTooLong`] when `out` is longer
/// than 255 hash lengths or 65,535 bytes; and [`Error::UnsupportedHash`]
/// for SHAKE. `out` is then unchanged.
pub fn hkdf_expand_label(
    hash: Algorithm,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let info = HkdfLabel::new(out.len(), label, context)?;
    hkdf::expand_dyn(hash, secret, info.as_bytes(), out).map_err(|error| match error {
        oxi_ssl_hash::Error::OutputTooLong => Error::OutputTooLong,
        _ => Error::UnsupportedHash,
    })
}

/// The bytes of one secret, in an allocation of exactly the hash's output
/// length, wiped on drop.
enum SecretBytes {
    Sha256(Box<[u8; 32]>),
    Sha384(Box<[u8; 48]>),
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        match self {
            Self::Sha256(bytes) => bytes.zeroize(),
            Self::Sha384(bytes) => bytes.zeroize(),
        }
    }
}

/// A hash-length secret and the suite it belongs to.
struct Secret {
    suite: CipherSuite,
    bytes: SecretBytes,
}

impl Secret {
    fn zeroed(suite: CipherSuite) -> Self {
        let bytes = match suite.suite_hash() {
            SuiteHash::Sha256 => SecretBytes::Sha256(Box::new([0; 32])),
            SuiteHash::Sha384 => SecretBytes::Sha384(Box::new([0; 48])),
        };
        Self { suite, bytes }
    }

    fn from_bytes(suite: CipherSuite, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != suite.hash_len() {
            return Err(Error::WrongSecretLength);
        }
        let mut secret = Self::zeroed(suite);
        secret.as_mut_bytes().copy_from_slice(bytes);
        Ok(secret)
    }

    fn as_bytes(&self) -> &[u8] {
        match &self.bytes {
            SecretBytes::Sha256(bytes) => &bytes[..],
            SecretBytes::Sha384(bytes) => &bytes[..],
        }
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        match &mut self.bytes {
            SecretBytes::Sha256(bytes) => &mut bytes[..],
            SecretBytes::Sha384(bytes) => &mut bytes[..],
        }
    }

    /// HKDF-Extract(salt, ikm), written in place. An empty salt is the
    /// "0" of §7.1: HMAC pads it to a hash length of zeros. It is not
    /// inlined, so `scripts/ct-check.sh` scans it as a root with `ikm`
    /// named: the PSK of the early secret, an external key under SHA-384
    /// among them, and each later stage's input.
    #[inline(never)]
    fn extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Self {
        let mut secret = Self::zeroed(suite);
        match &mut secret.bytes {
            SecretBytes::Sha256(prk) => hkdf::extract::<oxi_ssl_hash::Sha256>(salt, ikm, prk),
            SecretBytes::Sha384(prk) => {
                hkdf::extract::<oxi_ssl_hash::Sha384>(salt, ikm, prk);
            }
        }
        secret
    }

    /// HKDF-Expand-Label under this secret, through the suite's own
    /// instance of HKDF-Expand, so the constant-time scan follows the
    /// secret into it (`scripts/ct-scans/tls-key-schedule.scan`).
    fn expand_label(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let info = HkdfLabel::new(out.len(), label, context)?;
        let prk = self.as_bytes();
        with_suite_hash!(self.suite.suite_hash(), D => hkdf::expand::<D>(prk, info.as_bytes(), out))
            .map_err(|_| Error::OutputTooLong)
    }

    /// HKDF-Expand-Label(self, label, context, Hash.length), in a new home.
    /// It is not inlined, so `scripts/ct-check.sh` scans it as a root.
    #[inline(never)]
    fn expand_secret(&self, label: &[u8], context: &[u8]) -> Result<Self, Error> {
        let mut next = Self::zeroed(self.suite);
        self.expand_label(label, context, next.as_mut_bytes())?;
        Ok(next)
    }

    /// Derive-Secret(self, label, messages), given the transcript hash of
    /// the messages.
    fn derive(&self, label: &[u8], messages: &TranscriptHash) -> Result<Self, Error> {
        if messages.suite_hash() != self.suite.suite_hash() {
            return Err(Error::WrongHash);
        }
        self.expand_secret(label, messages.as_bytes())
    }

    /// Derive-Secret(self, label, ""), whose context is `Hash("")`.
    fn derive_empty(&self, label: &[u8]) -> Result<Self, Error> {
        self.derive(label, &TranscriptHash::of(self.suite.suite_hash(), &[]))
    }

    /// The next stage: HKDF-Extract(Derive-Secret(self, "derived", ""),
    /// ikm). It is not inlined, so `scripts/ct-check.sh` scans it as a
    /// root, with `ikm`, the shared secret, named.
    #[inline(never)]
    fn next_stage(&self, ikm: Option<&[u8]>) -> Result<Self, Error> {
        let derived = self.derive_empty(b"derived")?;
        let zeros = [0u8; MAX_HASH_LEN];
        let ikm = ikm.unwrap_or(&zeros[..self.suite.hash_len()]);
        Ok(Self::extract(self.suite, derived.as_bytes(), ikm))
    }
}

/// Declares a public secret type over [`Secret`], with the accessors every
/// secret has and a `Debug` that prints no secret bytes.
macro_rules! secret_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(Secret);

        impl $name {
            /// The cipher suite the secret belongs to.
            pub fn suite(&self) -> CipherSuite {
                self.0.suite
            }

            /// The secret's bytes, as long as the suite's hash output.
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("suite", &self.0.suite)
                    .finish_non_exhaustive()
            }
        }
    };
}

secret_type! {
    /// The early secret: `HKDF-Extract(0, PSK)`, the first stage of the
    /// key schedule.
    EarlySecret
}

secret_type! {
    /// The handshake secret: the early secret's next stage, keyed by the
    /// key exchange's shared secret.
    HandshakeSecret
}

secret_type! {
    /// The main secret (RFC 8446's master secret): the last stage of the
    /// key schedule.
    MainSecret
}

secret_type! {
    /// A traffic secret, from which a direction's record keys come (§7.3),
    /// its Finished key (§4.5.3), and its next generation (§7.2).
    TrafficSecret
}

secret_type! {
    /// An exporter secret, the early one or the main one (§7.5).
    ExporterSecret
}

secret_type! {
    /// The resumption secret, from which each ticket's PSK comes (§4.7.1).
    ResumptionSecret
}

secret_type! {
    /// The PSK of one session ticket (§4.7.1), to start the early secret
    /// of a resumed handshake.
    ResumptionPsk
}

secret_type! {
    /// The binder key of a PSK (§7.1), from which the PSK binder's Finished
    /// key comes (§4.3.11.2).
    BinderKey
}

secret_type! {
    /// A Finished key (§4.5.3): the HMAC key of a Finished message or a PSK
    /// binder.
    FinishedKey
}

/// Which binder label a PSK takes (§7.1). Distinct labels keep one kind of
/// PSK from standing in for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PskKind {
    /// A PSK provisioned outside TLS: "ext binder".
    External,
    /// A PSK from a session ticket: "res binder".
    Resumption,
}

impl EarlySecret {
    /// `HKDF-Extract(0, psk)`, or `HKDF-Extract(0, 0)` with no PSK, where 0
    /// is a hash length of zero bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use oxi_ssl_tls::{CipherSuite, EarlySecret};
    ///
    /// // RFC 8448 §3: the early secret of a handshake without a PSK.
    /// let early = EarlySecret::new(CipherSuite::Aes128GcmSha256, None);
    /// assert_eq!(early.as_bytes()[..4], [0x33, 0xad, 0x0a, 0x1c]);
    /// ```
    pub fn new(suite: CipherSuite, psk: Option<&[u8]>) -> Self {
        let zeros = [0u8; MAX_HASH_LEN];
        let ikm = psk.unwrap_or(&zeros[..suite.hash_len()]);
        Self(Secret::extract(suite, &[], ikm))
    }

    /// The binder key: Derive-Secret(early, "ext binder" or "res binder",
    /// "").
    ///
    /// # Errors
    ///
    /// None for the suites here; the `Result` carries HKDF's errors.
    pub fn binder_key(&self, kind: PskKind) -> Result<BinderKey, Error> {
        let label: &[u8] = match kind {
            PskKind::External => b"ext binder",
            PskKind::Resumption => b"res binder",
        };
        self.0.derive_empty(label).map(BinderKey)
    }

    /// `client_early_traffic_secret`: Derive-Secret(early, "c e traffic",
    /// ClientHello).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `client_hello` is not a hash of the suite's
    /// hash function.
    pub fn client_early_traffic_secret(
        &self,
        client_hello: &TranscriptHash,
    ) -> Result<TrafficSecret, Error> {
        self.0
            .derive(b"c e traffic", client_hello)
            .map(TrafficSecret)
    }

    /// `early_exporter_secret`: Derive-Secret(early, "e exp master",
    /// ClientHello).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `client_hello` is not a hash of the suite's
    /// hash function.
    pub fn early_exporter_secret(
        &self,
        client_hello: &TranscriptHash,
    ) -> Result<ExporterSecret, Error> {
        self.0
            .derive(b"e exp master", client_hello)
            .map(ExporterSecret)
    }

    /// The handshake secret: `HKDF-Extract(Derive-Secret(early, "derived",
    /// ""), shared_secret)`. The shared secret is the key exchange's output
    /// at whatever length it has, such as 64 bytes for X25519MLKEM768;
    /// `None`, for a PSK-only handshake, is a hash length of zero bytes.
    ///
    /// # Errors
    ///
    /// [`Error::WrongSecretLength`] for an empty shared secret, which no
    /// key exchange gives.
    pub fn into_handshake_secret(
        self,
        shared_secret: Option<&[u8]>,
    ) -> Result<HandshakeSecret, Error> {
        if shared_secret.is_some_and(<[u8]>::is_empty) {
            return Err(Error::WrongSecretLength);
        }
        self.0.next_stage(shared_secret).map(HandshakeSecret)
    }
}

impl HandshakeSecret {
    /// `client_handshake_traffic_secret`: Derive-Secret(handshake,
    /// "c hs traffic", ClientHello...ServerHello).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    pub fn client_handshake_traffic_secret(
        &self,
        transcript: &TranscriptHash,
    ) -> Result<TrafficSecret, Error> {
        self.0
            .derive(b"c hs traffic", transcript)
            .map(TrafficSecret)
    }

    /// `server_handshake_traffic_secret`: Derive-Secret(handshake,
    /// "s hs traffic", ClientHello...ServerHello).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    pub fn server_handshake_traffic_secret(
        &self,
        transcript: &TranscriptHash,
    ) -> Result<TrafficSecret, Error> {
        self.0
            .derive(b"s hs traffic", transcript)
            .map(TrafficSecret)
    }

    /// The main secret: `HKDF-Extract(Derive-Secret(handshake, "derived",
    /// ""), 0)`.
    ///
    /// # Errors
    ///
    /// None for the suites here; the `Result` carries HKDF's errors.
    pub fn into_main_secret(self) -> Result<MainSecret, Error> {
        self.0.next_stage(None).map(MainSecret)
    }
}

impl MainSecret {
    /// `client_application_traffic_secret_0`: Derive-Secret(main,
    /// "c ap traffic", ClientHello...server Finished).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    pub fn client_application_traffic_secret(
        &self,
        transcript: &TranscriptHash,
    ) -> Result<TrafficSecret, Error> {
        self.0
            .derive(b"c ap traffic", transcript)
            .map(TrafficSecret)
    }

    /// `server_application_traffic_secret_0`: Derive-Secret(main,
    /// "s ap traffic", ClientHello...server Finished).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    pub fn server_application_traffic_secret(
        &self,
        transcript: &TranscriptHash,
    ) -> Result<TrafficSecret, Error> {
        self.0
            .derive(b"s ap traffic", transcript)
            .map(TrafficSecret)
    }

    /// `exporter_secret`: Derive-Secret(main, "exp master",
    /// ClientHello...server Finished).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    pub fn exporter_secret(&self, transcript: &TranscriptHash) -> Result<ExporterSecret, Error> {
        self.0.derive(b"exp master", transcript).map(ExporterSecret)
    }

    /// `resumption_secret`: Derive-Secret(main, "res master",
    /// ClientHello...client Finished).
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    pub fn resumption_secret(
        &self,
        transcript: &TranscriptHash,
    ) -> Result<ResumptionSecret, Error> {
        self.0
            .derive(b"res master", transcript)
            .map(ResumptionSecret)
    }
}

impl TrafficSecret {
    /// A traffic secret from its bytes, such as one read from a key log.
    ///
    /// # Errors
    ///
    /// [`Error::WrongSecretLength`] unless `bytes` is the suite's hash
    /// length.
    pub fn from_bytes(suite: CipherSuite, bytes: &[u8]) -> Result<Self, Error> {
        Secret::from_bytes(suite, bytes).map(Self)
    }

    /// Moves to the next generation (§7.2): `application_traffic_secret_N+1
    /// = HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "",
    /// Hash.length)`. The old secret is wiped.
    ///
    /// # Errors
    ///
    /// None for the suites here; the `Result` carries HKDF's errors. The
    /// secret is then unchanged.
    pub fn update(&mut self) -> Result<(), Error> {
        self.0 = self.0.expand_secret(b"traffic upd", &[])?;
        Ok(())
    }

    /// The Finished key of this direction (§4.5.3):
    /// `HKDF-Expand-Label(secret, "finished", "", Hash.length)`.
    ///
    /// # Errors
    ///
    /// None for the suites here; the `Result` carries HKDF's errors.
    pub fn finished_key(&self) -> Result<FinishedKey, Error> {
        self.0.expand_secret(b"finished", &[]).map(FinishedKey)
    }

    /// The record key and IV of this direction (§7.3).
    ///
    /// # Errors
    ///
    /// None for the suites here; the `Result` carries HKDF's errors.
    pub fn traffic_keys(&self) -> Result<TrafficKeys, Error> {
        let mut material = Box::new(KeyMaterial {
            key: RecordKey::zeroed(self.0.suite.aead()),
            iv: [0; IV_LEN],
        });
        self.0
            .expand_label(b"key", &[], material.key.as_mut_bytes())?;
        self.0.expand_label(b"iv", &[], &mut material.iv)?;
        Ok(TrafficKeys { material })
    }
}

impl ExporterSecret {
    /// An exporter secret from its bytes, such as one read from a key log.
    ///
    /// # Errors
    ///
    /// [`Error::WrongSecretLength`] unless `bytes` is the suite's hash
    /// length.
    pub fn from_bytes(suite: CipherSuite, bytes: &[u8]) -> Result<Self, Error> {
        Secret::from_bytes(suite, bytes).map(Self)
    }

    /// TLS-Exporter (§7.5): fills `out` with
    /// `HKDF-Expand-Label(Derive-Secret(secret, label, ""), "exporter",
    /// Hash(context), out.len())`. An absent context and an empty one give
    /// the same output.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] for an empty label or one over 249 bytes,
    /// and [`Error::OutputTooLong`] for an output over 255 hash lengths.
    ///
    /// It is not inlined, so `scripts/ct-check.sh` scans it as a root.
    #[inline(never)]
    pub fn export(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let secret = self.0.derive_empty(label)?;
        let context = TranscriptHash::of(self.0.suite.suite_hash(), context);
        secret.expand_label(b"exporter", context.as_bytes(), out)
    }
}

impl ResumptionSecret {
    /// The PSK of the ticket with nonce `ticket_nonce` (§4.7.1):
    /// `HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce,
    /// Hash.length)`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLabel`] for a nonce over 255 bytes, which a
    /// NewSessionTicket cannot carry.
    pub fn ticket_psk(&self, ticket_nonce: &[u8]) -> Result<ResumptionPsk, Error> {
        self.0
            .expand_secret(b"resumption", ticket_nonce)
            .map(ResumptionPsk)
    }
}

impl ResumptionPsk {
    /// A ticket's PSK from its bytes, as a server's sealed ticket holds
    /// them.
    pub(crate) fn from_bytes(suite: CipherSuite, bytes: &[u8]) -> Result<Self, Error> {
        Secret::from_bytes(suite, bytes).map(Self)
    }

    /// A copy in a new allocation of its own, as a server's session cache
    /// hands out the session a stateful ticket names. It is not inlined,
    /// so `scripts/ct-check.sh` scans it as a root
    /// (`scripts/ct-scans/tls-key-schedule.scan`).
    #[cfg(feature = "std")]
    #[inline(never)]
    pub(crate) fn duplicate(&self) -> Self {
        let mut copy = Secret::zeroed(self.0.suite);
        copy.as_mut_bytes().copy_from_slice(self.0.as_bytes());
        Self(copy)
    }
}

impl BinderKey {
    /// The Finished key the PSK binder is computed with (§4.3.11.2).
    ///
    /// # Errors
    ///
    /// None for the suites here; the `Result` carries HKDF's errors.
    pub fn finished_key(&self) -> Result<FinishedKey, Error> {
        self.0.expand_secret(b"finished", &[]).map(FinishedKey)
    }
}

impl FinishedKey {
    /// `verify_data = HMAC(finished_key, transcript)` (§4.5.3), the content
    /// of a Finished message or a PSK binder.
    ///
    /// It is not inlined, so `scripts/ct-check.sh` scans it as a root.
    ///
    /// # Errors
    ///
    /// [`Error::WrongHash`] if `transcript` is not a hash of the suite's
    /// hash function.
    #[inline(never)]
    pub fn verify_data(&self, transcript: &TranscriptHash) -> Result<VerifyData, Error> {
        let hash = self.check(transcript)?;
        let mut bytes = [0u8; MAX_HASH_LEN];
        with_suite_hash!(hash, D => {
            let mut mac = self.hmac::<D>(transcript);
            let mut tag = D::ZEROED_OUTPUT;
            mac.finalize_into(&mut tag);
            for (slot, byte) in bytes.iter_mut().zip(tag.as_ref()) {
                *slot = *byte;
            }
        });
        Ok(VerifyData { hash, bytes })
    }

    /// Checks a received Finished message's or binder's `verify_data`
    /// against `transcript`, in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::BadFinished`] when it does not match, its length included,
    /// and [`Error::WrongHash`] as for
    /// [`verify_data`](FinishedKey::verify_data).
    pub fn verify(&self, transcript: &TranscriptHash, received: &[u8]) -> Result<(), Error> {
        let expected = self.verify_data(transcript)?;
        if bool::from(tags_match(expected.as_bytes(), received)) {
            Ok(())
        } else {
            Err(Error::BadFinished)
        }
    }

    fn check(&self, transcript: &TranscriptHash) -> Result<SuiteHash, Error> {
        let hash = self.0.suite.suite_hash();
        if transcript.suite_hash() == hash {
            Ok(hash)
        } else {
            Err(Error::WrongHash)
        }
    }

    /// HMAC under this key with `transcript` absorbed, keyed in place in
    /// its heap allocation, so no keyed state is moved or returned by
    /// value.
    fn hmac<D: Digest>(&self, transcript: &TranscriptHash) -> Box<Hmac<D>> {
        let mut mac = Box::<Hmac<D>>::default();
        mac.set_key(self.0.as_bytes());
        mac.update(transcript.as_bytes());
        mac
    }
}

/// Whether a received Finished or binder value is the one computed: the
/// lengths are public, and the bytes are compared with `subtle`, so the
/// time does not depend on where they differ. It is not inlined, so
/// `scripts/ct-check.sh` scans it as a function of its own
/// (`scripts/ct-scans/tls-resumption.scan`).
#[inline(never)]
pub(crate) fn tags_match(computed: &[u8], received: &[u8]) -> Choice {
    computed.ct_eq(received)
}

/// The `verify_data` of a Finished message or a PSK binder. It is sent in
/// the clear, so it is an ordinary value.
#[derive(Clone, Copy)]
pub struct VerifyData {
    hash: SuiteHash,
    bytes: [u8; MAX_HASH_LEN],
}

impl VerifyData {
    /// The value, as long as the suite's hash output.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.hash.output_len()]
    }
}

impl fmt::Debug for VerifyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyData(")?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// A record key, as long as its AEAD's key.
pub(crate) enum RecordKey {
    Aes128Gcm([u8; 16]),
    Aes256Gcm([u8; 32]),
    ChaCha20Poly1305([u8; 32]),
    Aes128Ccm([u8; 16]),
    Aes128Ccm8([u8; 16]),
}

impl RecordKey {
    fn zeroed(aead: AeadAlgorithm) -> Self {
        match aead {
            AeadAlgorithm::Aes128Gcm => Self::Aes128Gcm([0; 16]),
            AeadAlgorithm::Aes256Gcm => Self::Aes256Gcm([0; 32]),
            AeadAlgorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305([0; 32]),
            AeadAlgorithm::Aes128Ccm => Self::Aes128Ccm([0; 16]),
            AeadAlgorithm::Aes128Ccm8 => Self::Aes128Ccm8([0; 16]),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Aes128Gcm(key) | Self::Aes128Ccm(key) | Self::Aes128Ccm8(key) => key,
            Self::Aes256Gcm(key) | Self::ChaCha20Poly1305(key) => key,
        }
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        match self {
            Self::Aes128Gcm(key) | Self::Aes128Ccm(key) | Self::Aes128Ccm8(key) => key,
            Self::Aes256Gcm(key) | Self::ChaCha20Poly1305(key) => key,
        }
    }
}

/// A record key and IV in one heap allocation, wiped on drop.
pub(crate) struct KeyMaterial {
    pub(crate) key: RecordKey,
    pub(crate) iv: [u8; IV_LEN],
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.key.as_mut_bytes().zeroize();
        self.iv.zeroize();
    }
}

/// The record key and IV of one direction (§7.3): `[sender]_write_key` and
/// `[sender]_write_iv`. [`Sealer::new`](crate::Sealer::new) and
/// [`Opener::new`](crate::Opener::new) take them.
pub struct TrafficKeys {
    material: Box<KeyMaterial>,
}

impl TrafficKeys {
    /// The key, as long as the suite's AEAD key.
    pub fn key(&self) -> &[u8] {
        self.material.key.as_bytes()
    }

    /// The IV.
    pub fn iv(&self) -> &[u8; IV_LEN] {
        &self.material.iv
    }

    pub(crate) fn material(&self) -> &KeyMaterial {
        &self.material
    }
}

impl fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficKeys").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EarlySecret, ExporterSecret, HkdfLabel, PskKind, TrafficSecret, hkdf_expand_label,
    };
    use crate::{CipherSuite, Error, Transcript};
    use oxi_ssl_hash::Algorithm;

    const SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;

    /// RFC 8448 §3, "derive secret 'tls13 c hs traffic'": the info, with
    /// the transcript hash of ClientHello and ServerHello as context.
    #[test]
    fn hkdf_label_encodes_as_in_rfc_8448() {
        let context = [
            0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7, 0x42, 0x8c,
            0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f, 0x02, 0xed, 0x06, 0x3c,
            0xf0, 0xe1, 0xca, 0xd8,
        ];
        let info = HkdfLabel::new(32, b"c hs traffic", &context).expect("valid label");
        let mut expected = vec![0x00, 0x20, 0x12];
        expected.extend_from_slice(b"tls13 c hs traffic");
        expected.push(0x20);
        expected.extend_from_slice(&context);
        assert_eq!(info.as_bytes(), expected);
    }

    #[test]
    fn hkdf_label_takes_labels_of_1_to_249_bytes_and_contexts_up_to_255() {
        let mut out = [0u8; 32];
        for (label_len, context_len, ok) in [
            (0, 0, false),
            (1, 0, true),
            (249, 255, true),
            (250, 0, false),
            (1, 256, false),
        ] {
            let label = vec![b'a'; label_len];
            let context = vec![0; context_len];
            let result = hkdf_expand_label(Algorithm::Sha256, &[1; 32], &label, &context, &mut out);
            let expected = if ok { Ok(()) } else { Err(Error::InvalidLabel) };
            assert_eq!(result, expected, "label {label_len}, context {context_len}");
        }
    }

    #[test]
    fn hkdf_expand_label_refuses_more_than_255_hash_lengths() {
        let mut out = vec![7u8; 255 * 32 + 1];
        assert_eq!(
            hkdf_expand_label(Algorithm::Sha256, &[1; 32], b"x", &[], &mut out),
            Err(Error::OutputTooLong)
        );
        assert!(out.iter().all(|&b| b == 7), "written on error");
        let mut longest = vec![0u8; 255 * 32];
        assert_eq!(
            hkdf_expand_label(Algorithm::Sha256, &[1; 32], b"x", &[], &mut longest),
            Ok(())
        );
    }

    #[test]
    fn hkdf_expand_label_refuses_shake() {
        let mut out = [0u8; 16];
        assert_eq!(
            hkdf_expand_label(Algorithm::Shake128, &[1; 32], b"x", &[], &mut out),
            Err(Error::UnsupportedHash)
        );
    }

    #[test]
    fn secrets_are_as_long_as_their_hash() {
        for &suite in CipherSuite::ALL {
            let early = EarlySecret::new(suite, Some(b"psk"));
            assert_eq!(early.as_bytes().len(), suite.hash_len(), "{suite:?}");
            let binder = early.binder_key(PskKind::External).expect("derives");
            assert_eq!(binder.as_bytes().len(), suite.hash_len(), "{suite:?}");
            let handshake = early
                .into_handshake_secret(Some(&[9; 64]))
                .expect("derives");
            let main = handshake.into_main_secret().expect("derives");
            assert_eq!(main.as_bytes().len(), suite.hash_len(), "{suite:?}");
        }
    }

    #[test]
    fn a_transcript_of_another_hash_is_refused() {
        let early = EarlySecret::new(CipherSuite::Aes256GcmSha384, None);
        let mut transcript = Transcript::new();
        transcript.add(b"client hello");
        transcript
            .select(CipherSuite::Aes128GcmSha256)
            .expect("selected");
        let hash = transcript.hash().expect("selected");
        assert_eq!(
            early.client_early_traffic_secret(&hash).err(),
            Some(Error::WrongHash)
        );
        let finished = TrafficSecret::from_bytes(CipherSuite::Aes256GcmSha384, &[1; 48])
            .expect("48 bytes")
            .finished_key()
            .expect("derives");
        assert_eq!(finished.verify_data(&hash).err(), Some(Error::WrongHash));
    }

    #[test]
    fn external_and_resumption_binder_keys_differ() {
        let early = EarlySecret::new(SUITE, Some(&[5; 32]));
        let external = early.binder_key(PskKind::External).expect("derives");
        let resumption = early.binder_key(PskKind::Resumption).expect("derives");
        assert_ne!(external.as_bytes(), resumption.as_bytes());
    }

    #[test]
    fn traffic_secret_from_bytes_refuses_the_wrong_length() {
        for len in [0, 31, 33, 48] {
            assert_eq!(
                TrafficSecret::from_bytes(SUITE, &vec![1; len]).err(),
                Some(Error::WrongSecretLength),
                "{len} bytes"
            );
        }
    }

    #[test]
    fn verify_refuses_a_wrong_or_truncated_verify_data() {
        let key = TrafficSecret::from_bytes(SUITE, &[3; 32])
            .expect("32 bytes")
            .finished_key()
            .expect("derives");
        let mut transcript = Transcript::new();
        transcript.select(SUITE).expect("selected");
        let hash = transcript.hash().expect("selected");
        let good = key.verify_data(&hash).expect("derives");
        assert_eq!(key.verify(&hash, good.as_bytes()), Ok(()));
        let mut flipped = good.as_bytes().to_vec();
        flipped[31] ^= 1;
        assert_eq!(key.verify(&hash, &flipped), Err(Error::BadFinished));
        assert_eq!(
            key.verify(&hash, &good.as_bytes()[..31]),
            Err(Error::BadFinished)
        );
    }

    #[test]
    fn traffic_keys_have_the_suite_key_length() {
        for &suite in CipherSuite::ALL {
            let secret =
                TrafficSecret::from_bytes(suite, &vec![4; suite.hash_len()]).expect("hash length");
            let keys = secret.traffic_keys().expect("derives");
            assert_eq!(keys.key().len(), suite.key_len(), "{suite:?}");
        }
    }

    #[test]
    fn update_changes_the_secret_deterministically() {
        let mut first = TrafficSecret::from_bytes(SUITE, &[6; 32]).expect("32 bytes");
        let mut second = TrafficSecret::from_bytes(SUITE, &[6; 32]).expect("32 bytes");
        first.update().expect("derives");
        second.update().expect("derives");
        assert_ne!(first.as_bytes(), [6; 32]);
        assert_eq!(first.as_bytes(), second.as_bytes());
    }

    #[test]
    fn exporter_refuses_an_empty_label_and_overlong_output() {
        let early = EarlySecret::new(SUITE, None);
        let mut transcript = Transcript::new();
        transcript.select(SUITE).expect("selected");
        let exporter = early
            .early_exporter_secret(&transcript.hash().expect("selected"))
            .expect("derives");
        let mut out = vec![0u8; 32];
        assert_eq!(
            exporter.export(b"", b"", &mut out),
            Err(Error::InvalidLabel)
        );
        let mut long = vec![0u8; 255 * 32 + 1];
        assert_eq!(
            exporter.export(b"label", b"", &mut long),
            Err(Error::OutputTooLong)
        );
    }

    /// RFC 9846 §7.5, checked against Python's hmac module by the record
    /// layer's review: secret [7; 32], label "EXPERIMENTAL-x", context
    /// "some context", 40 bytes.
    #[test]
    fn exporter_with_a_context_matches_known_answers() {
        let expected = [
            (
                CipherSuite::Aes128GcmSha256,
                "e5da0aa9a3f71cb64ade57b3afdda3f73e4f5ca5f5d3438c0d8acd1b88a702a13ebe6f5b18f48ed6",
            ),
            (
                CipherSuite::Aes256GcmSha384,
                "579f42b1c06c49530a595e28b37c0e617a2ff0f37d5b37b31b43fde7965c2fc453e3470aa828ad05",
            ),
        ];
        for (suite, hex) in expected {
            let secret =
                ExporterSecret::from_bytes(suite, &vec![7; suite.hash_len()]).expect("length");
            let mut out = [0u8; 40];
            secret
                .export(b"EXPERIMENTAL-x", b"some context", &mut out)
                .expect("exports");
            let out: alloc::string::String =
                out.iter().map(|b| alloc::format!("{b:02x}")).collect();
            assert_eq!(out, hex, "{suite:?}");
        }
    }

    #[test]
    fn an_empty_verify_data_is_refused() {
        let key = TrafficSecret::from_bytes(SUITE, &[3; 32])
            .expect("32 bytes")
            .finished_key()
            .expect("derives");
        let mut transcript = Transcript::new();
        transcript.select(SUITE).expect("selected");
        let hash = transcript.hash().expect("selected");
        assert_eq!(key.verify(&hash, &[]), Err(Error::BadFinished));
    }

    /// A context of 200 bytes, whose length byte has its top bit set: the
    /// info is built here by hand, byte for byte.
    #[test]
    fn a_context_over_127_bytes_keeps_its_whole_length() {
        let context = [0xab; 200];
        let mut info = vec![0x00, 0x20, 6 + 10];
        info.extend_from_slice(b"tls13 resumption");
        info.push(200);
        info.extend_from_slice(&context);
        let mut expected = [0u8; 32];
        oxi_ssl_hash::hkdf::expand_dyn(Algorithm::Sha256, &[4; 32], &info, &mut expected)
            .expect("expands");
        let mut out = [0u8; 32];
        hkdf_expand_label(
            Algorithm::Sha256,
            &[4; 32],
            b"resumption",
            &context,
            &mut out,
        )
        .expect("expands");
        assert_eq!(out, expected);
        let resumption =
            super::ResumptionSecret(super::Secret::from_bytes(SUITE, &[4; 32]).expect("32 bytes"));
        let psk = resumption.ticket_psk(&context).expect("derives");
        assert_eq!(psk.as_bytes(), expected);
    }

    #[test]
    fn an_empty_shared_secret_is_refused() {
        let early = EarlySecret::new(SUITE, None);
        assert_eq!(
            early.into_handshake_secret(Some(&[])).err(),
            Some(Error::WrongSecretLength)
        );
    }
}
