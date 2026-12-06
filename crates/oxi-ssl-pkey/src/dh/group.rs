//! The named groups: RFC 7919's ffdhe groups, RFC 3526's MODP groups, and
//! RFC 5114's three groups with a small subgroup, under OpenSSL's names.

use super::constants::*;

/// A named finite-field Diffie-Hellman group, one of those
/// EVP_PKEY-DH(7) lists for OpenSSL's default provider.
///
/// ```
/// use oxi_ssl_pkey::dh::Group;
///
/// let group = Group::from_name("FFDHE2048").expect("a known group");
/// assert_eq!(group, Group::Ffdhe2048);
/// assert_eq!(group.name(), "ffdhe2048");
/// assert_eq!(group.params().bits(), 2048);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Group {
    /// RFC 7919's 2048-bit group.
    Ffdhe2048,
    /// RFC 7919's 3072-bit group.
    Ffdhe3072,
    /// RFC 7919's 4096-bit group.
    Ffdhe4096,
    /// RFC 7919's 6144-bit group.
    Ffdhe6144,
    /// RFC 7919's 8192-bit group.
    Ffdhe8192,
    /// RFC 3526's 1536-bit MODP group.
    Modp1536,
    /// RFC 3526's 2048-bit MODP group.
    Modp2048,
    /// RFC 3526's 3072-bit MODP group.
    Modp3072,
    /// RFC 3526's 4096-bit MODP group.
    Modp4096,
    /// RFC 3526's 6144-bit MODP group.
    Modp6144,
    /// RFC 3526's 8192-bit MODP group.
    Modp8192,
    /// RFC 5114's 1024-bit group with a 160-bit subgroup.
    Dh1024_160,
    /// RFC 5114's 2048-bit group with a 224-bit subgroup.
    Dh2048_224,
    /// RFC 5114's 2048-bit group with a 256-bit subgroup.
    Dh2048_256,
}

/// One group's constants and the lengths OpenSSL gives its private keys.
struct Row {
    name: &'static str,
    p: &'static [u8],
    g: &'static [u8],
    /// `None` for a safe-prime group, whose `q` is `(p - 1) / 2`.
    q: Option<&'static [u8]>,
    /// The security strength `s` SP 800-56A Rev. 3 gives the group
    /// (appendix D, table 25 and 26, and section 5.5.1.1 for RFC 5114's),
    /// from which OpenSSL takes the shortest private key it makes, `2 s`.
    security_bits: usize,
    /// The length of the private keys OpenSSL makes by default: RFC 7919's
    /// recommended exponent length for each size, appendix A, which it also
    /// uses for the MODP group of that size, and RFC 5114's subgroup size,
    /// capped at 224 bits (measured in docs/research/dh-oracle.md).
    default_private_bits: usize,
}

const TWO: [u8; 1] = [2];

impl Group {
    /// Every named group, in the order EVP_PKEY-DH(7) lists them.
    pub const ALL: [Self; 14] = [
        Self::Ffdhe2048,
        Self::Ffdhe3072,
        Self::Ffdhe4096,
        Self::Ffdhe6144,
        Self::Ffdhe8192,
        Self::Modp1536,
        Self::Modp2048,
        Self::Modp3072,
        Self::Modp4096,
        Self::Modp6144,
        Self::Modp8192,
        Self::Dh1024_160,
        Self::Dh2048_224,
        Self::Dh2048_256,
    ];

    fn row(self) -> Row {
        let safe = |name, p: &'static [u8], security_bits, default_private_bits| Row {
            name,
            p,
            g: &TWO,
            q: None,
            security_bits,
            default_private_bits,
        };
        match self {
            Self::Ffdhe2048 => safe("ffdhe2048", &FFDHE2048_P, 112, 225),
            Self::Ffdhe3072 => safe("ffdhe3072", &FFDHE3072_P, 128, 275),
            Self::Ffdhe4096 => safe("ffdhe4096", &FFDHE4096_P, 152, 325),
            Self::Ffdhe6144 => safe("ffdhe6144", &FFDHE6144_P, 176, 375),
            Self::Ffdhe8192 => safe("ffdhe8192", &FFDHE8192_P, 200, 400),
            Self::Modp1536 => safe("modp_1536", &MODP_1536_P, 96, 200),
            Self::Modp2048 => safe("modp_2048", &MODP_2048_P, 112, 225),
            Self::Modp3072 => safe("modp_3072", &MODP_3072_P, 128, 275),
            Self::Modp4096 => safe("modp_4096", &MODP_4096_P, 152, 325),
            Self::Modp6144 => safe("modp_6144", &MODP_6144_P, 176, 375),
            Self::Modp8192 => safe("modp_8192", &MODP_8192_P, 200, 400),
            Self::Dh1024_160 => Row {
                name: "dh_1024_160",
                p: &DH_1024_160_P,
                g: &DH_1024_160_G,
                q: Some(&DH_1024_160_Q),
                security_bits: 80,
                default_private_bits: 160,
            },
            Self::Dh2048_224 => Row {
                name: "dh_2048_224",
                p: &DH_2048_224_P,
                g: &DH_2048_224_G,
                q: Some(&DH_2048_224_Q),
                security_bits: 112,
                default_private_bits: 224,
            },
            Self::Dh2048_256 => Row {
                name: "dh_2048_256",
                p: &DH_2048_256_P,
                g: &DH_2048_256_G,
                q: Some(&DH_2048_256_Q),
                security_bits: 112,
                default_private_bits: 224,
            },
        }
    }

    /// OpenSSL's name for the group: `ffdhe2048`, `modp_1536`,
    /// `dh_2048_256`, and so on.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// Looks up a group by its OpenSSL name, in any letter case, as
    /// `openssl genpkey -pkeyopt group:` does.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|group| group.name().eq_ignore_ascii_case(name))
    }

    /// The prime `p`, big-endian.
    pub fn p(self) -> &'static [u8] {
        self.row().p
    }

    /// The generator `g`, big-endian.
    pub fn g(self) -> &'static [u8] {
        self.row().g
    }

    /// The subgroup order `q`, big-endian, for RFC 5114's groups; `None`
    /// for a safe-prime group, whose `q` is `(p - 1) / 2`.
    pub(super) fn explicit_q(self) -> Option<&'static [u8]> {
        self.row().q
    }

    /// Whether `p` is a safe prime, `2 q + 1`: the ffdhe and MODP groups.
    pub fn is_safe_prime(self) -> bool {
        self.row().q.is_none()
    }

    /// The security strength SP 800-56A Rev. 3 gives the group, in bits:
    /// 112, 128, 152, 176, and 200 for 2048 to 8192 bits, 96 for
    /// `modp_1536`, and 80, 112, and 112 for RFC 5114's.
    pub fn security_bits(self) -> usize {
        self.row().security_bits
    }

    /// The length in bits of the private keys OpenSSL makes in the group
    /// when no length is set: 225, 275, 325, 375, and 400 for 2048 to 8192
    /// bits (RFC 7919, appendix A), 200 for `modp_1536`, and 160, 224, and
    /// 224 for RFC 5114's.
    pub fn default_private_bits(self) -> usize {
        self.row().default_private_bits
    }

    /// The group's domain parameters.
    pub fn params(self) -> super::Params {
        super::Params::named(self)
    }
}

impl core::fmt::Display for Group {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}
