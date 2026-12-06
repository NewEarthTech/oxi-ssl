//! Named groups (RFC 9846 §4.3.7) as one registry, and the key exchange
//! of each: ECDHE over a curve (§7.4.2), a pure ML-KEM set
//! (draft-ietf-tls-mlkem-11), or a hybrid of the two (RFC 10024).
//!
//! A group's row holds its code point, the oracle's name, its kind, and
//! the lengths of the client share, the server share, and the shared
//! secret. Generating a share, answering one, and completing one read the
//! row and nothing else, so a new group is a new row.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_pkey::{ec, ml_kem, x448, x25519};
use oxi_ssl_rand::Rng;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;

/// The classical half of a group: an elliptic-curve Diffie-Hellman
/// exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ecdhe {
    /// X25519 (RFC 7748): 32-byte shares and secret.
    X25519,
    /// X448 (RFC 7748): 56-byte shares and secret.
    X448,
    /// A NIST curve: uncompressed SEC 1 points as shares, the
    /// x-coordinate as the secret (§4.3.8.2, §7.4.2).
    Nist(ec::Curve),
}

impl Ecdhe {
    /// The length of a share: a public key or an uncompressed point.
    pub const fn share_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
            Self::Nist(curve) => 1 + 2 * curve.field_len(),
        }
    }

    /// The length of the shared secret.
    pub const fn secret_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::X448 => 56,
            Self::Nist(curve) => curve.field_len(),
        }
    }
}

/// What a named group does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GroupKind {
    /// Elliptic-curve Diffie-Hellman.
    Ecdhe(Ecdhe),
    /// A pure ML-KEM set: the client sends an encapsulation key, the server
    /// a ciphertext.
    MlKem(ml_kem::ParameterSet),
    /// A hybrid of the two (RFC 10024): each share and the shared secret
    /// are the classical part and the ML-KEM part concatenated, in the
    /// order `kem_first` gives.
    Hybrid {
        /// The classical half.
        ecdhe: Ecdhe,
        /// The ML-KEM half.
        kem: ml_kem::ParameterSet,
        /// Whether the ML-KEM part comes first, as in X25519MLKEM768 for
        /// historical reasons (RFC 10024 §4.1); the others put the ECDHE
        /// part first.
        kem_first: bool,
    },
    /// A brainpool curve for TLS 1.3 (RFC 8734): tier 3, named only.
    Brainpool,
    /// A finite-field group (RFC 7919): tier 3, named only.
    Ffdhe,
    /// An SM2 group (RFC 8998, draft-yang-tls-hybrid-sm2-mlkem): tier 4,
    /// named only.
    Sm2,
}

/// One row of the registry.
struct Row {
    code: u16,
    name: &'static str,
    kind: GroupKind,
    client_share_len: usize,
    server_share_len: usize,
    shared_secret_len: usize,
}

/// Defines [`NamedGroup`] and its rows from one table.
macro_rules! groups {
    ($($(#[$doc:meta])* $variant:ident = $code:literal, $name:literal, $kind:expr,
       $client:literal, $server:literal, $secret:literal;)*) => {
        /// A named group (RFC 9846 §4.3.7): an entry of the IANA TLS
        /// Supported Groups registry.
        ///
        /// The registry names the tier 3 and tier 4 groups too, so they
        /// read and print by name; [`NamedGroup::is_supported`] is false
        /// for them, and no configuration offers or accepts them.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum NamedGroup {
            $($(#[$doc])* $variant,)*
        }

        impl NamedGroup {
            /// Every named group, in code point order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            const fn row(self) -> Row {
                match self {
                    $(Self::$variant => Row {
                        code: $code,
                        name: $name,
                        kind: $kind,
                        client_share_len: $client,
                        server_share_len: $server,
                        shared_secret_len: $secret,
                    },)*
                }
            }
        }
    };
}

use ml_kem::ParameterSet::{MlKem512, MlKem768, MlKem1024};

const P256: Ecdhe = Ecdhe::Nist(ec::Curve::P256);
const P384: Ecdhe = Ecdhe::Nist(ec::Curve::P384);
const P521: Ecdhe = Ecdhe::Nist(ec::Curve::P521);

groups! {
    /// `secp256r1` (23).
    Secp256r1 = 0x0017, "secp256r1", GroupKind::Ecdhe(P256), 65, 65, 32;
    /// `secp384r1` (24).
    Secp384r1 = 0x0018, "secp384r1", GroupKind::Ecdhe(P384), 97, 97, 48;
    /// `secp521r1` (25).
    Secp521r1 = 0x0019, "secp521r1", GroupKind::Ecdhe(P521), 133, 133, 66;
    /// `x25519` (29).
    X25519 = 0x001d, "x25519", GroupKind::Ecdhe(Ecdhe::X25519), 32, 32, 32;
    /// `x448` (30).
    X448 = 0x001e, "x448", GroupKind::Ecdhe(Ecdhe::X448), 56, 56, 56;
    /// `brainpoolP256r1tls13` (31), tier 3.
    BrainpoolP256r1Tls13 = 0x001f, "brainpoolP256r1tls13", GroupKind::Brainpool, 65, 65, 32;
    /// `brainpoolP384r1tls13` (32), tier 3.
    BrainpoolP384r1Tls13 = 0x0020, "brainpoolP384r1tls13", GroupKind::Brainpool, 97, 97, 48;
    /// `brainpoolP512r1tls13` (33), tier 3.
    BrainpoolP512r1Tls13 = 0x0021, "brainpoolP512r1tls13", GroupKind::Brainpool, 129, 129, 64;
    /// `curveSM2` (41), tier 4.
    CurveSm2 = 0x0029, "curveSM2", GroupKind::Sm2, 65, 65, 32;
    /// `ffdhe2048` (256), tier 3.
    Ffdhe2048 = 0x0100, "ffdhe2048", GroupKind::Ffdhe, 256, 256, 256;
    /// `ffdhe3072` (257), tier 3.
    Ffdhe3072 = 0x0101, "ffdhe3072", GroupKind::Ffdhe, 384, 384, 384;
    /// `ffdhe4096` (258), tier 3.
    Ffdhe4096 = 0x0102, "ffdhe4096", GroupKind::Ffdhe, 512, 512, 512;
    /// `ffdhe6144` (259), tier 3.
    Ffdhe6144 = 0x0103, "ffdhe6144", GroupKind::Ffdhe, 768, 768, 768;
    /// `ffdhe8192` (260), tier 3.
    Ffdhe8192 = 0x0104, "ffdhe8192", GroupKind::Ffdhe, 1024, 1024, 1024;
    /// `MLKEM512` (512).
    MlKem512 = 0x0200, "MLKEM512", GroupKind::MlKem(MlKem512), 800, 768, 32;
    /// `MLKEM768` (513).
    MlKem768 = 0x0201, "MLKEM768", GroupKind::MlKem(MlKem768), 1184, 1088, 32;
    /// `MLKEM1024` (514).
    MlKem1024 = 0x0202, "MLKEM1024", GroupKind::MlKem(MlKem1024), 1568, 1568, 32;
    /// `SecP256r1MLKEM768` (4587): P-256 first.
    SecP256r1MlKem768 = 0x11eb, "SecP256r1MLKEM768",
        GroupKind::Hybrid { ecdhe: P256, kem: MlKem768, kem_first: false }, 1249, 1153, 64;
    /// `X25519MLKEM768` (4588): ML-KEM-768 first.
    X25519MlKem768 = 0x11ec, "X25519MLKEM768",
        GroupKind::Hybrid { ecdhe: Ecdhe::X25519, kem: MlKem768, kem_first: true }, 1216, 1120, 64;
    /// `SecP384r1MLKEM1024` (4589): P-384 first.
    SecP384r1MlKem1024 = 0x11ed, "SecP384r1MLKEM1024",
        GroupKind::Hybrid { ecdhe: P384, kem: MlKem1024, kem_first: false }, 1665, 1665, 80;
    /// `curveSM2MLKEM768` (4590), tier 4.
    CurveSm2MlKem768 = 0x11ee, "curveSM2MLKEM768", GroupKind::Sm2, 1249, 1153, 64;
}

/// The longest shared secret of a supported group: SecP384r1MLKEM1024's.
const MAX_SHARED_SECRET_LEN: usize = 80;

impl NamedGroup {
    /// The IANA code point.
    pub const fn code(self) -> u16 {
        self.row().code
    }

    /// The group with code point `code`, if the registry names it.
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|group| group.code() == code)
    }

    /// The IANA name, which is also the name the oracle prints and accepts
    /// in `-groups`, such as `X25519MLKEM768`.
    pub const fn name(self) -> &'static str {
        self.row().name
    }

    /// The group named `name`, spelled as [`NamedGroup::name`] gives it.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|group| group.name() == name)
    }

    /// What the group does.
    pub const fn kind(self) -> GroupKind {
        self.row().kind
    }

    /// Whether the group's key exchange holds against a quantum computer:
    /// a pure ML-KEM set or a hybrid.
    pub(crate) const fn is_post_quantum(self) -> bool {
        matches!(self.kind(), GroupKind::MlKem(_) | GroupKind::Hybrid { .. })
    }

    /// The length of the client's key share.
    pub const fn client_share_len(self) -> usize {
        self.row().client_share_len
    }

    /// The length of the server's key share.
    pub const fn server_share_len(self) -> usize {
        self.row().server_share_len
    }

    /// The length of the shared secret the key schedule takes.
    pub const fn shared_secret_len(self) -> usize {
        self.row().shared_secret_len
    }

    /// Whether this crate implements the group, so a configuration may
    /// offer or accept it.
    pub const fn is_supported(self) -> bool {
        matches!(
            self.kind(),
            GroupKind::Ecdhe(_) | GroupKind::MlKem(_) | GroupKind::Hybrid { .. }
        )
    }
}

impl fmt::Display for NamedGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The shared secret of one key exchange, in a zeroed heap allocation that
/// is wiped on drop. A hybrid's two parts are written straight into their
/// places in it.
pub(crate) struct SharedSecret {
    bytes: Box<[u8; MAX_SHARED_SECRET_LEN]>,
    len: usize,
}

impl SharedSecret {
    fn zeroed(len: usize) -> Self {
        Self {
            bytes: Box::new([0; MAX_SHARED_SECRET_LEN]),
            len,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The slot of `len` bytes at `at`.
    fn slot(&mut self, at: usize, len: usize) -> &mut [u8] {
        &mut self.bytes[at..at + len]
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The private half of an ECDHE share.
enum EcdhePrivate {
    X25519(x25519::PrivateKey),
    X448(x448::PrivateKey),
    Nist(ec::PrivateKey),
}

impl EcdhePrivate {
    fn generate(ecdhe: Ecdhe, rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut rng = rng;
        match ecdhe {
            Ecdhe::X25519 => x25519::PrivateKey::generate(&mut rng)
                .map(Self::X25519)
                .map_err(|_| Error::Random),
            Ecdhe::X448 => x448::PrivateKey::generate(&mut rng)
                .map(Self::X448)
                .map_err(|_| Error::Random),
            Ecdhe::Nist(curve) => ec::PrivateKey::generate(curve, &mut rng)
                .map(Self::Nist)
                .map_err(|_| Error::Random),
        }
    }

    fn write_public(&self, out: &mut Vec<u8>) {
        match self {
            Self::X25519(key) => out.extend_from_slice(key.public_key().as_bytes()),
            Self::X448(key) => out.extend_from_slice(key.public_key().as_bytes()),
            Self::Nist(key) => out.extend_from_slice(&key.public_key().to_sec1(false)),
        }
    }

    /// The shared secret with `peer`, a share of `ecdhe`, into `out`, which
    /// is the secret's length (§7.4.2).
    ///
    /// The share must be the uncompressed form (§4.3.8.2) and on the
    /// curve; an X25519 or X448 result of all zeros is refused (§7.4.2).
    fn agree(&self, peer: &[u8], out: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::X25519(key) => {
                let peer: &[u8; 32] = peer.try_into().map_err(|_| Error::InvalidKeyShare)?;
                let secret = key
                    .diffie_hellman(&x25519::PublicKey::from_bytes(peer))
                    .map_err(|_| Error::InvalidKeyShare)?;
                out.copy_from_slice(secret.as_bytes());
            }
            Self::X448(key) => {
                let peer: &[u8; 56] = peer.try_into().map_err(|_| Error::InvalidKeyShare)?;
                let secret = key
                    .diffie_hellman(&x448::PublicKey::from_bytes(peer))
                    .map_err(|_| Error::InvalidKeyShare)?;
                out.copy_from_slice(secret.as_bytes());
            }
            Self::Nist(key) => {
                let curve = key.curve();
                if peer.len() != Ecdhe::Nist(curve).share_len() || peer.first() != Some(&4) {
                    return Err(Error::InvalidKeyShare);
                }
                let peer =
                    ec::PublicKey::from_sec1(curve, peer).map_err(|_| Error::InvalidKeyShare)?;
                let secret = key
                    .diffie_hellman(&peer)
                    .map_err(|_| Error::InvalidKeyShare)?;
                out.copy_from_slice(secret.as_bytes());
            }
        }
        Ok(())
    }
}

/// The client's private half of one key share: what it needs to complete
/// the exchange when the server answers. Dropping it wipes every secret it
/// holds.
pub(crate) struct KeyShare {
    group: NamedGroup,
    ecdhe: Option<EcdhePrivate>,
    kem: Option<ml_kem::DecapsulationKey>,
}

impl fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyShare")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// Where the ECDHE and ML-KEM parts of a hybrid's shares and secret sit.
struct Layout {
    ecdhe: Option<Ecdhe>,
    kem: Option<ml_kem::ParameterSet>,
    kem_first: bool,
}

impl Layout {
    fn of(group: NamedGroup) -> Result<Self, Error> {
        match group.kind() {
            GroupKind::Ecdhe(ecdhe) => Ok(Self {
                ecdhe: Some(ecdhe),
                kem: None,
                kem_first: false,
            }),
            GroupKind::MlKem(kem) => Ok(Self {
                ecdhe: None,
                kem: Some(kem),
                kem_first: true,
            }),
            GroupKind::Hybrid {
                ecdhe,
                kem,
                kem_first,
            } => Ok(Self {
                ecdhe: Some(ecdhe),
                kem: Some(kem),
                kem_first,
            }),
            GroupKind::Brainpool | GroupKind::Ffdhe | GroupKind::Sm2 => Err(Error::NoCommonGroup),
        }
    }

    /// Splits `share` into its ECDHE and ML-KEM parts, given the length of
    /// the ECDHE part.
    fn split<'a>(&self, share: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        let ecdhe_len = self.ecdhe.map_or(0, Ecdhe::share_len);
        if self.kem_first {
            let (kem, ecdhe) = share.split_at(share.len() - ecdhe_len);
            (ecdhe, kem)
        } else {
            share.split_at(ecdhe_len)
        }
    }

    /// Where the ECDHE and ML-KEM secrets sit in the shared secret.
    fn secret_offsets(&self) -> (usize, usize) {
        let ecdhe_len = self.ecdhe.map_or(0, Ecdhe::secret_len);
        if self.kem_first {
            (ml_kem::SHARED_SECRET_LEN, 0)
        } else {
            (0, ecdhe_len)
        }
    }
}

impl KeyShare {
    /// A new key share for `group`, and the public share to send: the
    /// client's `key_exchange` (§4.3.8).
    ///
    /// # Errors
    ///
    /// [`Error::NoCommonGroup`] for a group this crate does not implement,
    /// and [`Error::Random`] when the generator fails.
    pub(crate) fn generate(group: NamedGroup, rng: &mut dyn Rng) -> Result<(Self, Vec<u8>), Error> {
        let layout = Layout::of(group)?;
        let ecdhe = layout
            .ecdhe
            .map(|ecdhe| EcdhePrivate::generate(ecdhe, rng))
            .transpose()?;
        let mut rng = rng;
        let kem = layout
            .kem
            .map(|set| ml_kem::DecapsulationKey::generate(set, &mut rng))
            .transpose()
            .map_err(|_| Error::Random)?;
        let mut public = Vec::with_capacity(group.client_share_len());
        let write_ecdhe = |public: &mut Vec<u8>| {
            if let Some(ecdhe) = &ecdhe {
                ecdhe.write_public(public);
            }
        };
        if !layout.kem_first {
            write_ecdhe(&mut public);
        }
        if let Some(kem) = &kem {
            public.extend_from_slice(kem.encapsulation_key().as_bytes());
        }
        if layout.kem_first {
            write_ecdhe(&mut public);
        }
        Ok((Self { group, ecdhe, kem }, public))
    }

    pub(crate) fn group(&self) -> NamedGroup {
        self.group
    }

    /// Completes the exchange with the server's share, consuming the
    /// private half. It combines a hybrid's two secrets, so it is not
    /// inlined, and `scripts/ct-check.sh` scans it as a root
    /// (`scripts/ct-scans/tls-key-schedule.scan`).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKeyShare`] when the share is not the group's server
    /// share length, its ECDHE part fails the checks of §4.3.8.2 and
    /// §7.4.2, or its ML-KEM ciphertext has the wrong length (RFC 10024
    /// §4.2), and [`Error::KeyExchange`] when decapsulation fails for any
    /// other reason.
    #[inline(never)]
    pub(crate) fn complete(self, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != self.group.server_share_len() {
            return Err(Error::InvalidKeyShare);
        }
        let layout = Layout::of(self.group)?;
        let (ecdhe_share, kem_share) = layout.split(server_share);
        let (ecdhe_at, kem_at) = layout.secret_offsets();
        let mut secret = SharedSecret::zeroed(self.group.shared_secret_len());
        if let (Some(private), Some(ecdhe)) = (&self.ecdhe, layout.ecdhe) {
            private.agree(ecdhe_share, secret.slot(ecdhe_at, ecdhe.secret_len()))?;
        }
        if let Some(kem) = &self.kem {
            let kem_secret = kem.decapsulate(kem_share).map_err(|error| match error {
                ml_kem::Error::CiphertextLength => Error::InvalidKeyShare,
                _ => Error::KeyExchange,
            })?;
            secret
                .slot(kem_at, ml_kem::SHARED_SECRET_LEN)
                .copy_from_slice(kem_secret.as_bytes());
        }
        Ok(secret)
    }
}

/// The server's side of the exchange: answers the client's share for
/// `group` with its own and the shared secret.
///
/// The randomness is drawn here, the ECDHE key and ML-KEM's message `m`
/// (FIPS 203 Algorithm 20), so that whether the generator worked is known
/// before any secret exists; [`respond_with`] does the rest.
///
/// # Errors
///
/// [`Error::InvalidKeyShare`] when the client's share is not the group's
/// client share length, its ECDHE part fails the checks of §4.3.8.2 and
/// §7.4.2, or its ML-KEM encapsulation key fails the check of FIPS 203
/// §7.2 (RFC 10024 §4.2); [`Error::Random`] when the generator fails; and
/// [`Error::NoCommonGroup`] for a group this crate does not implement.
pub(crate) fn respond(
    group: NamedGroup,
    client_share: &[u8],
    rng: &mut dyn Rng,
) -> Result<(Vec<u8>, SharedSecret), Error> {
    let layout = Layout::of(group)?;
    if client_share.len() != group.client_share_len() {
        return Err(Error::InvalidKeyShare);
    }
    let (_, kem_share) = layout.split(client_share);
    let encapsulation_key = layout
        .kem
        .map(|set| ml_kem::EncapsulationKey::from_bytes(set, kem_share))
        .transpose()
        .map_err(|_| Error::InvalidKeyShare)?;
    let ecdhe = layout
        .ecdhe
        .map(|ecdhe| EcdhePrivate::generate(ecdhe, rng))
        .transpose()?;
    let mut m = Zeroizing::new([0u8; 32]);
    if encapsulation_key.is_some() {
        rng.fill_bytes(&mut *m).map_err(|_| Error::Random)?;
    }
    respond_with(
        group,
        &layout,
        client_share,
        ecdhe.as_ref(),
        encapsulation_key.as_ref(),
        &m,
    )
}

/// [`respond`] with the server's ECDHE key and ML-KEM message drawn and
/// the client's ML-KEM key read: the shared secret, its ECDHE and ML-KEM
/// parts written into their places, and the server's share. It combines a
/// hybrid's two secrets, so it is not inlined, and `scripts/ct-check.sh`
/// scans it as a root (`scripts/ct-scans/tls-key-schedule.scan`).
#[inline(never)]
fn respond_with(
    group: NamedGroup,
    layout: &Layout,
    client_share: &[u8],
    ecdhe: Option<&EcdhePrivate>,
    encapsulation_key: Option<&ml_kem::EncapsulationKey>,
    m: &[u8; 32],
) -> Result<(Vec<u8>, SharedSecret), Error> {
    let (ecdhe_share, _) = layout.split(client_share);
    let (ecdhe_at, kem_at) = layout.secret_offsets();
    let mut secret = SharedSecret::zeroed(group.shared_secret_len());
    if let (Some(private), Some(kind)) = (ecdhe, layout.ecdhe) {
        private.agree(ecdhe_share, secret.slot(ecdhe_at, kind.secret_len()))?;
    }
    let kem = encapsulation_key.map(|key| (key, m, secret.slot(kem_at, ml_kem::SHARED_SECRET_LEN)));
    let public = server_share(layout.kem_first, ecdhe, kem, group.server_share_len());
    Ok((public, secret))
}

/// The server's share, `len` bytes: its ECDHE public key and, for a group
/// with ML-KEM, the ciphertext of the encapsulation of `m` to the client's
/// key, in the group's order (RFC 10024 §3). The encapsulation's shared
/// secret goes into `kem`'s slot.
///
/// Both halves of the share are public, but what oxi-ssl-pkey returns is
/// opaque to the constant-time scan, which sees the ciphertext as secret as
/// the shared secret beside it. This is the one place that handles what
/// the encapsulation returns and that writes the share, so the scan names
/// it public (`scripts/ct-scans/tls-key-schedule.scan`); the shared secret
/// only moves into its slot here.
#[inline(never)]
fn server_share(
    kem_first: bool,
    ecdhe: Option<&EcdhePrivate>,
    kem: Option<(&ml_kem::EncapsulationKey, &[u8; 32], &mut [u8])>,
    len: usize,
) -> Vec<u8> {
    let mut public = Vec::with_capacity(len);
    let mut ciphertext = Vec::new();
    if let Some((key, m, slot)) = kem {
        let (encapsulated, kem_secret) = key.encapsulate_internal(m);
        slot.copy_from_slice(kem_secret.as_bytes());
        ciphertext = encapsulated;
    }
    if kem_first {
        public.extend_from_slice(&ciphertext);
    }
    if let Some(ecdhe) = ecdhe {
        ecdhe.write_public(&mut public);
    }
    if !kem_first {
        public.extend_from_slice(&ciphertext);
    }
    public
}

#[cfg(test)]
mod tests {
    use super::{Ecdhe, GroupKind, KeyShare, NamedGroup, respond};
    use crate::Error;
    use crate::test_support::TestRng;
    use oxi_ssl_pkey::ml_kem;

    #[test]
    fn code_points_are_the_iana_assignments() {
        let expected = [
            ("secp256r1", 23),
            ("secp384r1", 24),
            ("secp521r1", 25),
            ("x25519", 29),
            ("x448", 30),
            ("MLKEM512", 512),
            ("MLKEM768", 513),
            ("MLKEM1024", 514),
            ("SecP256r1MLKEM768", 4587),
            ("X25519MLKEM768", 4588),
            ("SecP384r1MLKEM1024", 4589),
        ];
        for (name, code) in expected {
            let group = NamedGroup::from_name(name).expect(name);
            assert_eq!(group.code(), code, "{name}");
            assert_eq!(NamedGroup::from_code(code), Some(group), "{name}");
            assert!(group.is_supported(), "{name}");
        }
    }

    #[test]
    fn share_lengths_follow_from_each_kind() {
        for &group in NamedGroup::ALL {
            let (client, server, secret) = match group.kind() {
                GroupKind::Ecdhe(ecdhe) => {
                    (ecdhe.share_len(), ecdhe.share_len(), ecdhe.secret_len())
                }
                GroupKind::MlKem(set) => (set.encapsulation_key_len(), set.ciphertext_len(), 32),
                GroupKind::Hybrid { ecdhe, kem, .. } => (
                    ecdhe.share_len() + kem.encapsulation_key_len(),
                    ecdhe.share_len() + kem.ciphertext_len(),
                    ecdhe.secret_len() + 32,
                ),
                GroupKind::Brainpool | GroupKind::Ffdhe | GroupKind::Sm2 => continue,
            };
            assert_eq!(group.client_share_len(), client, "{group}");
            assert_eq!(group.server_share_len(), server, "{group}");
            assert_eq!(group.shared_secret_len(), secret, "{group}");
        }
    }

    #[test]
    fn hybrid_lengths_are_rfc_10024s() {
        let lengths = |group: NamedGroup| {
            (
                group.client_share_len(),
                group.server_share_len(),
                group.shared_secret_len(),
            )
        };
        assert_eq!(lengths(NamedGroup::X25519MlKem768), (1216, 1120, 64));
        assert_eq!(lengths(NamedGroup::SecP256r1MlKem768), (1249, 1153, 64));
        assert_eq!(lengths(NamedGroup::SecP384r1MlKem1024), (1665, 1665, 80));
    }

    #[test]
    fn tier_3_and_4_groups_are_named_but_not_supported() {
        for name in [
            "brainpoolP256r1tls13",
            "ffdhe2048",
            "curveSM2",
            "curveSM2MLKEM768",
        ] {
            let group = NamedGroup::from_name(name).expect(name);
            assert!(!group.is_supported(), "{name}");
            let mut rng = TestRng::new(0);
            assert_eq!(
                KeyShare::generate(group, &mut rng).err().map(|_| ()),
                Some(()),
                "{name}"
            );
        }
    }

    #[test]
    fn both_sides_reach_the_same_secret_for_every_supported_group() {
        let mut rng = TestRng::new(1);
        for &group in NamedGroup::ALL.iter().filter(|g| g.is_supported()) {
            let (share, public) = KeyShare::generate(group, &mut rng).expect("generates");
            assert_eq!(public.len(), group.client_share_len(), "{group}");
            let (reply, server_secret) = respond(group, &public, &mut rng).expect("responds");
            assert_eq!(reply.len(), group.server_share_len(), "{group}");
            let client_secret = share.complete(&reply).expect("completes");
            assert_eq!(
                client_secret.as_bytes(),
                server_secret.as_bytes(),
                "{group}"
            );
            assert_eq!(
                client_secret.as_bytes().len(),
                group.shared_secret_len(),
                "{group}"
            );
        }
    }

    #[test]
    fn x25519_mlkem768_puts_the_kem_part_first() {
        let mut rng = TestRng::new(2);
        let group = NamedGroup::X25519MlKem768;
        let (share, public) = KeyShare::generate(group, &mut rng).expect("generates");
        let ek = &public[..1184];
        assert!(ml_kem::EncapsulationKey::from_bytes(ml_kem::ParameterSet::MlKem768, ek).is_ok());
        let (reply, server_secret) = respond(group, &public, &mut rng).expect("responds");
        let kem_secret = share
            .kem
            .as_ref()
            .expect("hybrid")
            .decapsulate(&reply[..1088])
            .expect("decapsulates");
        assert_eq!(&server_secret.as_bytes()[..32], kem_secret.as_bytes());
    }

    #[test]
    fn secp256r1_mlkem768_puts_the_point_first() {
        let mut rng = TestRng::new(3);
        let (_, public) =
            KeyShare::generate(NamedGroup::SecP256r1MlKem768, &mut rng).expect("generates");
        assert_eq!(public[0], 4, "uncompressed point");
        assert!(
            ml_kem::EncapsulationKey::from_bytes(ml_kem::ParameterSet::MlKem768, &public[65..])
                .is_ok()
        );
    }

    #[test]
    fn the_secp_hybrids_put_the_ecdh_part_first_in_shares_and_secret() {
        // RFC 10024: SecP256r1MLKEM768 and SecP384r1MLKEM1024 carry the point
        // and then the ML-KEM part, and their shared secret is the ECDH
        // secret and then the ML-KEM one.
        let mut rng = TestRng::new(8);
        for (group, point_len, ecdh_len) in [
            (NamedGroup::SecP256r1MlKem768, 65, 32),
            (NamedGroup::SecP384r1MlKem1024, 97, 48),
        ] {
            let (share, public) = KeyShare::generate(group, &mut rng).expect("generates");
            let (reply, server_secret) = respond(group, &public, &mut rng).expect("responds");
            let mut ecdh = alloc::vec![0; ecdh_len];
            share
                .ecdhe
                .as_ref()
                .expect("hybrid")
                .agree(&reply[..point_len], &mut ecdh)
                .expect("agrees");
            let kem = share
                .kem
                .as_ref()
                .expect("hybrid")
                .decapsulate(&reply[point_len..])
                .expect("decapsulates");
            let secret = server_secret.as_bytes();
            assert_eq!(&secret[..ecdh_len], &ecdh[..], "{group}");
            assert_eq!(&secret[ecdh_len..], kem.as_bytes(), "{group}");
        }
    }

    #[test]
    fn a_share_of_the_wrong_length_is_refused_both_ways() {
        let mut rng = TestRng::new(4);
        for &group in NamedGroup::ALL.iter().filter(|g| g.is_supported()) {
            let (share, public) = KeyShare::generate(group, &mut rng).expect("generates");
            assert_eq!(
                respond(group, &public[1..], &mut rng).err(),
                Some(Error::InvalidKeyShare),
                "{group}"
            );
            let (reply, _) = respond(group, &public, &mut rng).expect("responds");
            assert_eq!(
                share.complete(&reply[1..]).err(),
                Some(Error::InvalidKeyShare),
                "{group}"
            );
        }
    }

    #[test]
    fn an_all_zero_x25519_result_is_refused() {
        let mut rng = TestRng::new(5);
        let (_, public) = KeyShare::generate(NamedGroup::X25519, &mut rng).expect("generates");
        let _ = public;
        let zero_order_point = [0u8; 32];
        assert_eq!(
            respond(NamedGroup::X25519, &zero_order_point, &mut rng).err(),
            Some(Error::InvalidKeyShare)
        );
        let (share, _) = KeyShare::generate(NamedGroup::X25519, &mut rng).expect("generates");
        assert_eq!(
            share.complete(&zero_order_point).err(),
            Some(Error::InvalidKeyShare)
        );
    }

    #[test]
    fn a_point_off_the_curve_or_compressed_is_refused() {
        let mut rng = TestRng::new(6);
        let (share, public) =
            KeyShare::generate(NamedGroup::Secp256r1, &mut rng).expect("generates");
        let mut off_curve = public.clone();
        off_curve[64] ^= 1;
        assert_eq!(
            respond(NamedGroup::Secp256r1, &off_curve, &mut rng).err(),
            Some(Error::InvalidKeyShare)
        );
        let mut compressed_tag = public.clone();
        compressed_tag[0] = 2;
        assert_eq!(
            share.complete(&compressed_tag).err(),
            Some(Error::InvalidKeyShare)
        );
    }

    #[test]
    fn an_encapsulation_key_failing_the_modulus_check_is_refused() {
        let mut rng = TestRng::new(7);
        let (_, mut public) =
            KeyShare::generate(NamedGroup::MlKem768, &mut rng).expect("generates");
        // The first coefficient becomes 0xfff, which is at least q.
        public[0] = 0xff;
        public[1] |= 0x0f;
        assert_eq!(
            respond(NamedGroup::MlKem768, &public, &mut rng).err(),
            Some(Error::InvalidKeyShare)
        );
    }

    #[test]
    fn ecdhe_lengths_are_the_sec1_lengths() {
        assert_eq!(Ecdhe::Nist(oxi_ssl_pkey::ec::Curve::P521).share_len(), 133);
        assert_eq!(Ecdhe::Nist(oxi_ssl_pkey::ec::Curve::P521).secret_len(), 66);
    }
}
