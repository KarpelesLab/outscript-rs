//! Kaspa addresses: the CashAddr-like bech32 variant of rusty-kaspa's
//! `crypto/addresses` crate.
//!
//! An address is `prefix:payload`, where the payload is the version byte and
//! the key or script hash in 5-bit groups (charset
//! `qpzry9x8gf2tvdw0s3jn54khce6mua7l`) followed by an 8-character, 40-bit
//! checksum. The checksum is CashAddr's polymod over the low 5 bits of each
//! prefix character, a zero separator, the payload groups and eight zero
//! groups. Unlike CashAddr the version byte is the address type itself
//! (0, 1 or 8), with no size bits, and only lowercase text is accepted.

use core::fmt;
use core::str::FromStr;

use crate::{Error, InlineBytes};

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The longest address text: [`KaspaAddress::encode_to_slice`] never writes
/// more (a `kaspatest:` ECDSA address, 9 + 1 + 55 + 8 characters).
pub const ADDRESS_MAX_LEN: usize = 73;

/// The network an address belongs to, named by its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Prefix {
    /// `kaspa`.
    Mainnet,
    /// `kaspatest`.
    Testnet,
    /// `kaspasim`.
    Simnet,
    /// `kaspadev`.
    Devnet,
}

impl Prefix {
    /// The prefix text, without the `:`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Prefix::Mainnet => "kaspa",
            Prefix::Testnet => "kaspatest",
            Prefix::Simnet => "kaspasim",
            Prefix::Devnet => "kaspadev",
        }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Prefix {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "kaspa" => Ok(Prefix::Mainnet),
            "kaspatest" => Ok(Prefix::Testnet),
            "kaspasim" => Ok(Prefix::Simnet),
            "kaspadev" => Ok(Prefix::Devnet),
            _ => Err(Error::UnsupportedNetwork),
        }
    }
}

/// The address type, which is its version byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AddressVersion {
    /// Pay to a 32-byte x-only Schnorr key (version 0).
    PubKey,
    /// Pay to a 33-byte compressed ECDSA key (version 1).
    PubKeyEcdsa,
    /// Pay to the 32-byte BLAKE2b-256 hash of a script (version 8).
    ScriptHash,
}

impl AddressVersion {
    /// The version byte.
    pub const fn to_u8(self) -> u8 {
        match self {
            AddressVersion::PubKey => 0,
            AddressVersion::PubKeyEcdsa => 1,
            AddressVersion::ScriptHash => 8,
        }
    }

    /// The version of a version byte.
    pub const fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(AddressVersion::PubKey),
            1 => Ok(AddressVersion::PubKeyEcdsa),
            8 => Ok(AddressVersion::ScriptHash),
            _ => Err(Error::UnsupportedAddressVersion(v)),
        }
    }

    /// The payload length of this version: 32, 33 or 32 bytes.
    pub const fn payload_len(self) -> usize {
        match self {
            AddressVersion::PubKeyEcdsa => 33,
            _ => 32,
        }
    }
}

fn polymod_step(c: u64, d: u8) -> u64 {
    let c0 = c >> 35;
    let mut c = ((c & 0x07_ffff_ffff) << 5) ^ u64::from(d);
    const G: [u64; 5] = [
        0x98_f2bc_8e61,
        0x79_b76d_99e2,
        0xf3_3e5f_b3c4,
        0xae_2eab_e2a8,
        0x1e_4f43_e470,
    ];
    for (i, g) in G.iter().enumerate() {
        if (c0 >> i) & 1 != 0 {
            c ^= g;
        }
    }
    c
}

fn prefix_polymod(prefix: &str) -> u64 {
    let mut c = 1;
    for b in prefix.bytes() {
        c = polymod_step(c, b & 0x1f);
    }
    polymod_step(c, 0)
}

fn charset_rev(c: u8) -> Option<u8> {
    CHARSET.iter().position(|&x| x == c).map(|i| i as u8)
}

/// Encodes `version || payload` under `prefix` without the `prefix:` part
/// (what rusty-kaspa calls the encoded payload) into `out`, returning its
/// length. Any prefix and payload length are allowed here; [`KaspaAddress`]
/// checks them.
pub fn encode_payload_to_slice(
    prefix: &str,
    version: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let bits = (payload.len() + 1) * 8;
    let n = bits.div_ceil(5) + 8;
    if out.len() < n {
        return Err(Error::BufferTooSmall);
    }
    let mut chk = prefix_polymod(prefix);
    let mut acc: u32 = 0;
    let mut nbits = 0;
    let mut i = 0;
    let mut emit = |v: u8, chk: &mut u64, i: &mut usize| {
        *chk = polymod_step(*chk, v);
        out[*i] = CHARSET[usize::from(v)];
        *i += 1;
    };
    for &b in core::iter::once(&version).chain(payload) {
        acc = (acc << 8) | u32::from(b);
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            emit(((acc >> nbits) & 31) as u8, &mut chk, &mut i);
        }
    }
    if nbits > 0 {
        emit(((acc << (5 - nbits)) & 31) as u8, &mut chk, &mut i);
    }
    for _ in 0..8 {
        chk = polymod_step(chk, 0);
    }
    let chk = chk ^ 1;
    for k in 0..8 {
        out[i] = CHARSET[((chk >> (35 - 5 * k)) & 31) as usize];
        i += 1;
    }
    Ok(i)
}

/// Decodes an encoded payload (the text after `prefix:`) into the version
/// byte and the payload, written to `out`; returns the version and the
/// payload length. As in rusty-kaspa, the bits left over after the last full
/// byte are ignored.
pub fn decode_payload_to_slice(
    prefix: &str,
    text: &str,
    out: &mut [u8],
) -> Result<(u8, usize), Error> {
    let text = text.as_bytes();
    if text.len() < 8 {
        return Err(Error::InvalidLength);
    }
    let (data, sum) = text.split_at(text.len() - 8);
    let mut chk = prefix_polymod(prefix);
    let mut acc: u32 = 0;
    let mut nbits = 0;
    let mut version = None;
    let mut n = 0;
    for &c in data {
        let v = charset_rev(c).ok_or(Error::InvalidAddress)?;
        chk = polymod_step(chk, v);
        acc = ((acc << 5) | u32::from(v)) & 0xfff;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            let b = (acc >> nbits) as u8;
            if version.is_none() {
                version = Some(b);
            } else {
                *out.get_mut(n).ok_or(Error::InvalidLength)? = b;
                n += 1;
            }
        }
    }
    let mut expect: u64 = 0;
    for &c in sum {
        let v = charset_rev(c).ok_or(Error::InvalidAddress)?;
        expect = (expect << 5) | u64::from(v);
    }
    for _ in 0..8 {
        chk = polymod_step(chk, 0);
    }
    if chk ^ 1 != expect {
        return Err(Error::BadChecksum);
    }
    Ok((version.ok_or(Error::InvalidLength)?, n))
}

/// A Kaspa address: a network prefix, a version and its 32- or 33-byte
/// payload.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KaspaAddress {
    prefix: Prefix,
    version: AddressVersion,
    payload: [u8; 33],
}

impl KaspaAddress {
    /// An address of `version` with `payload`, which must be
    /// [`AddressVersion::payload_len`] bytes.
    pub fn new(prefix: Prefix, version: AddressVersion, payload: &[u8]) -> Result<Self, Error> {
        if payload.len() != version.payload_len() {
            return Err(Error::InvalidLength);
        }
        let mut p = [0u8; 33];
        p[..payload.len()].copy_from_slice(payload);
        Ok(KaspaAddress {
            prefix,
            version,
            payload: p,
        })
    }

    /// The pay-to-pubkey (Schnorr) address of an x-only key.
    pub fn p2pk(prefix: Prefix, xonly: &[u8; 32]) -> Self {
        Self::new(prefix, AddressVersion::PubKey, xonly).expect("32 bytes")
    }

    /// The pay-to-pubkey-ECDSA address of a compressed key.
    pub fn p2pk_ecdsa(prefix: Prefix, compressed: &[u8; 33]) -> Self {
        Self::new(prefix, AddressVersion::PubKeyEcdsa, compressed).expect("33 bytes")
    }

    /// The pay-to-script-hash address of a script hash.
    pub fn p2sh(prefix: Prefix, script_hash: &[u8; 32]) -> Self {
        Self::new(prefix, AddressVersion::ScriptHash, script_hash).expect("32 bytes")
    }

    /// The pay-to-script-hash address of a redeem script: its (unkeyed)
    /// BLAKE2b-256.
    pub fn p2sh_from_redeem_script(prefix: Prefix, redeem_script: &[u8]) -> Self {
        Self::p2sh(prefix, &crate::hash::blake2b_256(redeem_script))
    }

    /// The network prefix.
    pub fn prefix(&self) -> Prefix {
        self.prefix
    }

    /// The version.
    pub fn version(&self) -> AddressVersion {
        self.version
    }

    /// The key or script hash.
    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.version.payload_len()]
    }

    /// Writes the address text into `out` ([`ADDRESS_MAX_LEN`] bytes
    /// suffice), returning its length.
    pub fn encode_to_slice(&self, out: &mut [u8]) -> Result<usize, Error> {
        let p = self.prefix.as_str();
        if out.len() < p.len() + 1 {
            return Err(Error::BufferTooSmall);
        }
        out[..p.len()].copy_from_slice(p.as_bytes());
        out[p.len()] = b':';
        let n = encode_payload_to_slice(
            p,
            self.version.to_u8(),
            self.payload(),
            &mut out[p.len() + 1..],
        )?;
        Ok(p.len() + 1 + n)
    }

    /// The version of the script public key paying this address: 0 for
    /// every standard script.
    pub fn script_version(&self) -> u16 {
        0
    }

    /// The script paying this address (rusty-kaspa's
    /// `pay_to_address_script`): `OP_DATA_32 <x> OP_CHECKSIG`,
    /// `OP_DATA_33 <key> OP_CHECKSIGECDSA` or
    /// `OP_BLAKE2B OP_DATA_32 <hash> OP_EQUAL`.
    pub fn script(&self) -> InlineBytes<35> {
        let (head, tail): (&[u8], u8) = match self.version {
            AddressVersion::PubKey => (&[OP_DATA_32], OP_CHECKSIG),
            AddressVersion::PubKeyEcdsa => (&[OP_DATA_33], OP_CHECKSIGECDSA),
            AddressVersion::ScriptHash => (&[OP_BLAKE2B, OP_DATA_32], OP_EQUAL),
        };
        let mut buf = [0u8; 35];
        let p = self.payload();
        buf[..head.len()].copy_from_slice(head);
        buf[head.len()..head.len() + p.len()].copy_from_slice(p);
        let n = head.len() + p.len();
        buf[n] = tail;
        InlineBytes::from_slice(&buf[..n + 1]).expect("at most 35 bytes")
    }

    /// The address a script public key pays (rusty-kaspa's
    /// `extract_script_pub_key_address`): only the three standard scripts
    /// under script version 0 have one.
    pub fn from_script(prefix: Prefix, script_version: u16, script: &[u8]) -> Result<Self, Error> {
        if script_version != 0 {
            return Err(Error::UnsupportedScript);
        }
        match script {
            [OP_DATA_32, key @ .., OP_CHECKSIG] if key.len() == 32 => {
                Self::new(prefix, AddressVersion::PubKey, key)
            }
            [OP_DATA_33, key @ .., OP_CHECKSIGECDSA] if key.len() == 33 => {
                Self::new(prefix, AddressVersion::PubKeyEcdsa, key)
            }
            [OP_BLAKE2B, OP_DATA_32, hash @ .., OP_EQUAL] if hash.len() == 32 => {
                Self::new(prefix, AddressVersion::ScriptHash, hash)
            }
            _ => Err(Error::UnsupportedScript),
        }
    }
}

/// `OP_DATA_32`: push the next 32 bytes.
pub const OP_DATA_32: u8 = 0x20;
/// `OP_DATA_33`: push the next 33 bytes.
pub const OP_DATA_33: u8 = 0x21;
/// `OP_DATA_65`: push the next 65 bytes (a signature and its hash type).
pub const OP_DATA_65: u8 = 0x41;
/// `OP_EQUAL`.
pub const OP_EQUAL: u8 = 0x87;
/// `OP_BLAKE2B`: the unkeyed BLAKE2b-256 of the top item.
pub const OP_BLAKE2B: u8 = 0xaa;
/// `OP_CHECKSIGECDSA`.
pub const OP_CHECKSIGECDSA: u8 = 0xab;
/// `OP_CHECKSIG` (Schnorr).
pub const OP_CHECKSIG: u8 = 0xac;

impl FromStr for KaspaAddress {
    type Err = Error;

    /// Parses `prefix:payload`. The prefix is required, as in rusty-kaspa.
    fn from_str(s: &str) -> Result<Self, Error> {
        let (prefix, text) = s.split_once(':').ok_or(Error::InvalidAddress)?;
        let prefix: Prefix = prefix.parse()?;
        let mut buf = [0u8; 33];
        let (version, n) = decode_payload_to_slice(prefix.as_str(), text, &mut buf)?;
        Self::new(prefix, AddressVersion::from_u8(version)?, &buf[..n])
    }
}

impl fmt::Display for KaspaAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; ADDRESS_MAX_LEN];
        let n = self
            .encode_to_slice(&mut buf)
            .expect("buffer sized for an address");
        f.write_str(core::str::from_utf8(&buf[..n]).expect("ASCII"))
    }
}

impl fmt::Debug for KaspaAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KaspaAddress({self})")
    }
}
