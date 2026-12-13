//! SS58 addresses: a network prefix (one byte below 64, two bytes up to
//! 16383), a 32-byte account id and a 2-byte checksum (the first bytes of
//! BLAKE2b-512 of `"SS58PRE" || prefix || account`), in base58. No heap.
//! Prefixes 46 and 47 are reserved by the
//! [SS58 registry](https://github.com/paritytech/ss58-registry/blob/main/ss58-registry.json).

use core::fmt;
use core::str::FromStr;

use purecrypto::hash::{Blake2b512, Digest};

use crate::Error;

/// The SS58 prefix of Polkadot (and its system parachains, Asset Hub
/// included).
pub const POLKADOT: u16 = 0;
/// The SS58 prefix of Kusama (and its system parachains).
pub const KUSAMA: u16 = 2;
/// The generic Substrate SS58 prefix (`5...` addresses).
pub const SUBSTRATE: u16 = 42;
/// The largest SS58 prefix (14 bits).
pub const MAX_PREFIX: u16 = 16383;
/// The longest SS58 string of a 32-byte account id, in bytes.
pub const MAX_LEN: usize = 50;

/// A 32-byte Substrate account id: an sr25519 or ed25519 public key, or
/// the BLAKE2b-256 of a compressed secp256k1 key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct AccountId32(pub [u8; 32]);

impl AccountId32 {
    /// The account id of an ECDSA (secp256k1) key: BLAKE2b-256 of its
    /// 33-byte compressed form.
    pub fn from_ecdsa_public(compressed: &[u8; 33]) -> Self {
        AccountId32(purecrypto::hash::blake2b256(compressed))
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The SS58 address of this account under `prefix`.
    pub fn to_ss58(&self, prefix: u16) -> Result<Ss58Address, Error> {
        Ss58Address::new(prefix, *self)
    }
}

impl From<[u8; 32]> for AccountId32 {
    fn from(b: [u8; 32]) -> Self {
        AccountId32(b)
    }
}

impl AsRef<[u8]> for AccountId32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

fn checksum(prefix: &[u8], body: &[u8; 32]) -> [u8; 2] {
    let mut h = Blake2b512::new();
    h.update(b"SS58PRE");
    h.update(prefix);
    h.update(body);
    let d = h.finalize();
    [d[0], d[1]]
}

/// The encoded prefix bytes and their count.
fn prefix_bytes(prefix: u16) -> Result<([u8; 2], usize), Error> {
    match prefix {
        46 | 47 => Err(Error::UnsupportedNetwork),
        0..=63 => Ok(([prefix as u8, 0], 1)),
        64..=MAX_PREFIX => {
            let first = ((prefix & 0b1111_1100) as u8 >> 2) | 0b0100_0000;
            let second = ((prefix >> 8) as u8) | (((prefix & 0b11) as u8) << 6);
            Ok(([first, second], 2))
        }
        _ => Err(Error::UnsupportedNetwork),
    }
}

/// Writes the SS58 string of `account` under `prefix` into `out`,
/// returning it. [`MAX_LEN`] bytes always suffice. Fails with
/// [`Error::UnsupportedNetwork`] for 46, 47 or a prefix above [`MAX_PREFIX`].
pub fn encode_to_slice<'a>(
    prefix: u16,
    account: &AccountId32,
    out: &'a mut [u8],
) -> Result<&'a str, Error> {
    let (p, plen) = prefix_bytes(prefix)?;
    let mut raw = [0u8; 36];
    raw[..plen].copy_from_slice(&p[..plen]);
    raw[plen..plen + 32].copy_from_slice(&account.0);
    let cs = checksum(&p[..plen], &account.0);
    raw[plen + 32..plen + 34].copy_from_slice(&cs);
    let n = crate::base58::encode_to_slice(&raw[..plen + 34], out)
        .map_err(|_| Error::BufferTooSmall)?;
    Ok(core::str::from_utf8(&out[..n]).expect("base58 is ASCII"))
}

/// Decodes an SS58 address of a 32-byte account id into its prefix and
/// account. Fails with [`Error::InvalidAddress`] for bad base58, a
/// reserved prefix, a two-byte encoding of a prefix below 64 or a wrong
/// length, and with [`Error::BadChecksum`] for a bad checksum.
pub fn decode(s: &str) -> Result<(u16, AccountId32), Error> {
    if s.len() > MAX_LEN {
        return Err(Error::InvalidAddress);
    }
    let mut raw = [0u8; MAX_LEN];
    let n = crate::base58::decode_to_slice(s, &mut raw).map_err(|_| Error::InvalidAddress)?;
    let raw = &raw[..n];
    let (prefix, plen) = match raw.first() {
        Some(&b @ 0..=63) => (u16::from(b), 1),
        Some(&b @ 64..=127) => {
            let second = *raw.get(1).ok_or(Error::InvalidAddress)?;
            let lower = (b << 2) | (second >> 6);
            let upper = second & 0b0011_1111;
            (u16::from(lower) | (u16::from(upper) << 8), 2)
        }
        _ => return Err(Error::InvalidAddress),
    };
    // Check against the encoder so reserved identifiers and non-minimal
    // two-byte aliases cannot parse as valid network addresses.
    let (_, canonical_len) = prefix_bytes(prefix).map_err(|_| Error::InvalidAddress)?;
    if plen != canonical_len || raw.len() != plen + 34 {
        return Err(Error::InvalidAddress);
    }
    let mut body = [0u8; 32];
    body.copy_from_slice(&raw[plen..plen + 32]);
    if checksum(&raw[..plen], &body) != raw[plen + 32..] {
        return Err(Error::BadChecksum);
    }
    Ok((prefix, AccountId32(body)))
}

/// An SS58 address: a prefix and an account id. Displays as, and parses
/// from, its SS58 string.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Ss58Address {
    prefix: u16,
    account: AccountId32,
}

impl Ss58Address {
    /// The address of `account` under `prefix`; fails with
    /// [`Error::UnsupportedNetwork`] for 46, 47 or a prefix above [`MAX_PREFIX`].
    pub fn new(prefix: u16, account: AccountId32) -> Result<Self, Error> {
        prefix_bytes(prefix)?;
        Ok(Ss58Address { prefix, account })
    }

    /// The network prefix.
    pub fn prefix(&self) -> u16 {
        self.prefix
    }

    /// The account id.
    pub fn account(&self) -> AccountId32 {
        self.account
    }
}

impl fmt::Display for Ss58Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; MAX_LEN];
        let s = encode_to_slice(self.prefix, &self.account, &mut buf).map_err(|_| fmt::Error)?;
        f.write_str(s)
    }
}

impl FromStr for Ss58Address {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let (prefix, account) = decode(s)?;
        Ok(Ss58Address { prefix, account })
    }
}
