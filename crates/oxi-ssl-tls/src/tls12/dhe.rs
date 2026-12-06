//! Finite-field Diffie-Hellman for the DHE and DHE_PSK suites (RFC 5246
//! §7.4.3 and §8.1.2, RFC 4279 §3, RFC 7919), over `oxi_ssl_pkey::dh`.
//!
//! Each side makes a key pair for one handshake and gives it up in that
//! handshake's one agreement: [`Ephemeral::agree`] takes the key by value,
//! and nothing else holds one, so no key is ever used twice. That is what
//! keeps TLS 1.2's pre-master secret out of the Raccoon attack (Merget and
//! others, 2020): RFC 5246 §8.1.2 strips the leading zero bytes of `Z`
//! before the PRF, so the time the PRF takes tells something of `Z`, and
//! the attack needs many handshakes with one key to learn anything from it.
//!
//! A peer's public value is checked in full (SP 800-56A Rev. 3, section
//! 5.6.2.3.1): `1 < y < p - 1`, and `y` in the subgroup of order `q`, which
//! for the named safe-prime groups here is the Jacobi symbol of `y`.

use alloc::vec::Vec;

use oxi_ssl_pkey::dh;
use oxi_ssl_rand::Rng;

use crate::{Error, NamedGroup};

/// The FFDHE groups of RFC 7919 a configuration may name, with the
/// `oxi_ssl_pkey::dh` group of each.
const FFDHE: [(NamedGroup, dh::Group); 5] = [
    (NamedGroup::Ffdhe2048, dh::Group::Ffdhe2048),
    (NamedGroup::Ffdhe3072, dh::Group::Ffdhe3072),
    (NamedGroup::Ffdhe4096, dh::Group::Ffdhe4096),
    (NamedGroup::Ffdhe6144, dh::Group::Ffdhe6144),
    (NamedGroup::Ffdhe8192, dh::Group::Ffdhe8192),
];

/// The groups a client takes from a server: the FFDHE groups, and the MODP
/// groups of RFC 3526 of 2048 bits or more, which a server that does not
/// know RFC 7919 picks (OpenSSL 3.5's picks the one as long as its key).
/// No other group, named or not: RFC 7919 §3.1 leaves a server's own group
/// to the client's policy, and this one takes none, since checking one
/// costs a primality test and its order's factors.
const TAKEN: [dh::Group; 10] = [
    dh::Group::Ffdhe2048,
    dh::Group::Ffdhe3072,
    dh::Group::Ffdhe4096,
    dh::Group::Ffdhe6144,
    dh::Group::Ffdhe8192,
    dh::Group::Modp2048,
    dh::Group::Modp3072,
    dh::Group::Modp4096,
    dh::Group::Modp6144,
    dh::Group::Modp8192,
];

/// The `oxi_ssl_pkey::dh` group of an FFDHE named group, or `None` for any
/// other group.
pub(crate) fn ffdhe(group: NamedGroup) -> Option<dh::Group> {
    FFDHE
        .iter()
        .find(|(named, _)| *named == group)
        .map(|(_, group)| *group)
}

/// The named group of an FFDHE group, or `None` for a MODP group.
pub(crate) fn named(group: dh::Group) -> Option<NamedGroup> {
    FFDHE
        .iter()
        .find(|(_, dh)| *dh == group)
        .map(|(named, _)| *named)
}

/// Whether `code` is in the range RFC 7919 §2 reserves for FFDHE groups,
/// known or not.
pub(crate) const fn is_ffdhe_code(code: u16) -> bool {
    code >= 0x0100 && code <= 0x01ff
}

/// The group of a server's `dh_p` and `dh_g`, if the client takes it: one
/// of [`TAKEN`], and, when the client offered FFDHE groups, `offered`, an
/// FFDHE group among them or a MODP group (RFC 7919 §3).
///
/// # Errors
///
/// [`Error::InsufficientSecurity`] for parameters of any other group (RFC
/// 7919 §3), and [`Error::IllegalParameter`] for an FFDHE group the client
/// did not offer, which RFC 7919 §4 forbids a server to pick.
pub(crate) fn server_group(
    p: &[u8],
    g: &[u8],
    offered: Option<&[NamedGroup]>,
) -> Result<dh::Group, Error> {
    let group = dh::Params::new(p, g, None)
        .ok()
        .and_then(|params| params.group())
        .filter(|group| TAKEN.contains(group))
        .ok_or(Error::InsufficientSecurity)?;
    match (named(group), offered) {
        (Some(group), Some(offered)) if !offered.contains(&group) => Err(Error::IllegalParameter),
        _ => Ok(group),
    }
}

/// A peer's public value `y` in `group`, checked in full.
///
/// # Errors
///
/// [`Error::InvalidDhPublicKey`] when `y` is not in `[2, p - 2]` or not in
/// the subgroup of order `q`; RFC 7919 §3 and §4 end the handshake with
/// `handshake_failure` for a value out of range.
pub(crate) fn peer_key(group: dh::Group, y: &[u8]) -> Result<dh::PublicKey, Error> {
    dh::PublicKey::new(&group.params(), y).map_err(|_| Error::InvalidDhPublicKey)
}

/// A key pair made for one handshake. It is neither `Clone` nor kept
/// anywhere but the state of the handshake that made it, and
/// [`Ephemeral::agree`] consumes it.
pub(crate) struct Ephemeral(dh::PrivateKey);

impl Ephemeral {
    /// A new key pair in `group`, of the private length OpenSSL draws for
    /// it (RFC 7919 appendix A), and its public value `g^x mod p`, at the
    /// length of `p`.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when `rng` fails.
    pub(crate) fn generate(group: dh::Group, rng: &mut dyn Rng) -> Result<(Self, Vec<u8>), Error> {
        let mut rng = rng;
        let key = dh::PrivateKey::generate(&group.params(), &mut rng).map_err(|_| Error::Random)?;
        let public = key.public_key().to_bytes();
        Ok((Self(key), public))
    }

    /// The group of the key pair.
    pub(crate) fn group(&self) -> Option<dh::Group> {
        self.0.params().group()
    }

    /// The pre-master secret with `peer` (RFC 5246 §8.1.2): `Z` with its
    /// leading zero bytes stripped. The key pair is gone after it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidDhPublicKey`] when the agreement refuses `peer`, or
    /// `Z` is 0 or 1, which a checked key in a named group cannot give.
    pub(crate) fn agree(self, peer: &dh::PublicKey) -> Result<dh::SharedSecret, Error> {
        self.0
            .diffie_hellman_unpadded(peer)
            .map_err(|_| Error::InvalidDhPublicKey)
    }
}

#[cfg(test)]
mod tests {
    use super::{Ephemeral, ffdhe, is_ffdhe_code, named, peer_key, server_group};
    use crate::test_support::TestRng;
    use crate::{Error, NamedGroup};
    use oxi_ssl_pkey::dh;

    #[test]
    fn both_sides_reach_the_same_unpadded_secret_with_fresh_keys() {
        let mut rng = TestRng::new(5);
        let (client, client_public) =
            Ephemeral::generate(dh::Group::Ffdhe2048, &mut rng).expect("generates");
        let (server, server_public) =
            Ephemeral::generate(dh::Group::Ffdhe2048, &mut rng).expect("generates");
        assert_eq!(client_public.len(), 256);
        assert_ne!(client_public, server_public);
        assert_eq!(client.group(), Some(dh::Group::Ffdhe2048));
        let to_server = peer_key(dh::Group::Ffdhe2048, &client_public).expect("valid");
        let to_client = peer_key(dh::Group::Ffdhe2048, &server_public).expect("valid");
        let ours = client.agree(&to_client).expect("agrees");
        let theirs = server.agree(&to_server).expect("agrees");
        assert_eq!(ours.as_bytes(), theirs.as_bytes());
        assert_ne!(ours.as_bytes().first(), Some(&0), "leading zeros stripped");
    }

    #[test]
    fn the_premaster_secret_is_z_without_its_leading_zero_bytes() {
        // Draw pairs until Z, padded to the length of p, starts with a zero
        // byte (one pair in 256): the agreement gives it without that byte
        // (RFC 5246 §8.1.2), as OpenSSL's TLS 1.2 does.
        let group = dh::Group::Ffdhe2048;
        let mut rng = TestRng::new(6);
        for _ in 0..4096 {
            let (ours, _) = Ephemeral::generate(group, &mut rng).expect("generates");
            let theirs = dh::PrivateKey::generate(&group.params(), &mut rng).expect("generates");
            let padded = theirs.diffie_hellman(ours.0.public_key()).expect("agrees");
            if padded.as_bytes()[0] != 0 {
                continue;
            }
            let stripped = ours.agree(theirs.public_key()).expect("agrees");
            let zeros = padded
                .as_bytes()
                .iter()
                .take_while(|&&byte| byte == 0)
                .count();
            assert_eq!(stripped.as_bytes(), &padded.as_bytes()[zeros..]);
            return;
        }
        panic!("no Z with a leading zero byte in 4096 pairs");
    }

    #[test]
    fn a_peer_value_out_of_range_or_out_of_the_subgroup_is_refused() {
        let group = dh::Group::Ffdhe2048;
        let p = group.p();
        let minus = |by: u8| {
            let mut value = p.to_vec();
            let last = value.len() - 1;
            value[last] -= by;
            value
        };
        for (name, y) in [
            ("0", alloc::vec![0]),
            ("1", alloc::vec![1]),
            ("p - 1", minus(1)),
            ("p", p.to_vec()),
            // -2 is a quadratic non-residue modulo a safe prime p = 7 mod 8.
            ("p - 2", minus(2)),
        ] {
            assert_eq!(
                peer_key(group, &y).err(),
                Some(Error::InvalidDhPublicKey),
                "{name}"
            );
        }
        let mut padded = alloc::vec![0; 3];
        padded.push(4);
        assert!(peer_key(group, &padded).is_ok(), "leading zeros are taken");
    }

    #[test]
    fn a_client_takes_the_named_safe_prime_groups_of_2048_bits_or_more() {
        for group in [
            dh::Group::Ffdhe2048,
            dh::Group::Ffdhe3072,
            dh::Group::Ffdhe4096,
            dh::Group::Ffdhe6144,
            dh::Group::Ffdhe8192,
            dh::Group::Modp2048,
            dh::Group::Modp3072,
            dh::Group::Modp4096,
            dh::Group::Modp6144,
            dh::Group::Modp8192,
        ] {
            assert_eq!(server_group(group.p(), group.g(), None), Ok(group));
        }
        for group in [
            dh::Group::Modp1536,
            dh::Group::Dh1024_160,
            dh::Group::Dh2048_224,
            dh::Group::Dh2048_256,
        ] {
            assert_eq!(
                server_group(group.p(), group.g(), None),
                Err(Error::InsufficientSecurity),
                "{group}"
            );
        }
        // A prime of its own: ffdhe2048's with another generator.
        let p = dh::Group::Ffdhe2048.p();
        assert_eq!(
            server_group(p, &[5], None),
            Err(Error::InsufficientSecurity)
        );
        assert_eq!(
            server_group(&p[1..], &[2], None),
            Err(Error::InsufficientSecurity)
        );
        // Offered FFDHE groups bind the server to them, not to MODP.
        let offered = [NamedGroup::Ffdhe2048];
        let ffdhe3072 = dh::Group::Ffdhe3072;
        assert_eq!(
            server_group(ffdhe3072.p(), ffdhe3072.g(), Some(&offered)),
            Err(Error::IllegalParameter)
        );
        let modp = dh::Group::Modp2048;
        assert_eq!(server_group(modp.p(), modp.g(), Some(&offered)), Ok(modp));
    }

    #[test]
    fn named_and_ffdhe_map_the_five_groups_both_ways() {
        for &group in NamedGroup::ALL {
            match ffdhe(group) {
                Some(dh) => assert_eq!(named(dh), Some(group)),
                None => assert!(!is_ffdhe_code(group.code()) || group.code() > 0x0104),
            }
        }
        assert!(is_ffdhe_code(0x0100) && is_ffdhe_code(0x01ff));
        assert!(!is_ffdhe_code(0x00ff) && !is_ffdhe_code(0x0200));
        assert_eq!(named(dh::Group::Modp2048), None);
    }
}
